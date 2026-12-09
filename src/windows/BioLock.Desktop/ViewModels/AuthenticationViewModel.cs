using System.Collections.ObjectModel;
using System.Globalization;
using System.Text.Json;
using System.Windows.Media;
using BioLock.Core.Enums;
using BioLock.Core.Exceptions;
using BioLock.Core.Interfaces;
using BioLock.Core.Models;
using BioLock.Desktop.Services;
using BioLock.Protocol.Companion;
using BioLock.Protocol.Messages;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace BioLock.Desktop.ViewModels;

public sealed partial class AuthenticationViewModel(
    IAuthenticationService authenticationService,
    ICompanionDeviceService companionDeviceService,
    IAgentIpcClient ipcClient,
    IUnlockPromptService unlockPromptService,
    IConfirmationDialogService confirmationDialogService,
    TimeProvider timeProvider) : ObservableObject, IDisposable
{
    private CancellationTokenSource? _pairingPollCts;
    private DateTimeOffset? _pairingExpiresAtUtc;
    private string _lastRenderedQrPayload = string.Empty;

    public ObservableCollection<PairedDeviceSummary> PairedDevices { get; } = [];
    [ObservableProperty]
    private bool _isPasswordConfigured;

    [ObservableProperty]
    private bool _isPinConfigured;

    [ObservableProperty]
    private bool _isPinEnabled;

    [ObservableProperty]
    private bool _isWindowsHelloEnabled;

    [ObservableProperty]
    private bool _isAndroidBiometricEnabled;

    [ObservableProperty]
    private int _activePairedDeviceCount;

    [ObservableProperty]
    private string _windowsHelloStatusText = "Checking Windows Hello availability...";

    [ObservableProperty]
    private bool _canEnableWindowsHello;

    [ObservableProperty]
    private string _companionStatusText = "Pair an Android device running BioLock Companion to approve unlocks with your phone's fingerprint.";

    [ObservableProperty]
    private string _companionTransportText = "Checking BioLock Agent companion listener...";

    [ObservableProperty]
    private bool _isPairingActive;

    [ObservableProperty]
    private bool _hasPairingSessionVisible;

    [ObservableProperty]
    private bool _isPairingExpired;

    [ObservableProperty]
    private bool _isAwaitingPhoneConnection;

    [ObservableProperty]
    private bool _isAwaitingDesktopApproval;

    [ObservableProperty]
    private ImageSource? _pairingQrImage;

    [ObservableProperty]
    private string _pairingCountdownText = string.Empty;

    [ObservableProperty]
    private string _pairingConnectionStatusText = "Awaiting QR scan";

    [ObservableProperty]
    private string _pairingHostNameText = string.Empty;

    [ObservableProperty]
    private string _pairingHostIdText = string.Empty;

    [ObservableProperty]
    private string _pairingCertFingerprintText = string.Empty;

    [ObservableProperty]
    private string _pairingNetworkGuidanceText = string.Empty;

    [ObservableProperty]
    private string _pairingHostAddressText = string.Empty;

    [ObservableProperty]
    private string _pairingPortText = string.Empty;

    [ObservableProperty]
    private string _pairingTokenText = string.Empty;

    [ObservableProperty]
    private string _pairingQrPayloadText = string.Empty;

    [ObservableProperty]
    private string _pairingConfirmationCode = string.Empty;

    [ObservableProperty]
    private string _pendingPairingDeviceText = string.Empty;

    [ObservableProperty]
    private string _pendingPairingFingerprintText = string.Empty;

    [ObservableProperty]
    private string _pairingSessionMessage = string.Empty;

    [ObservableProperty]
    private string _currentPassword = string.Empty;

    [ObservableProperty]
    private string _newPassword = string.Empty;

    [ObservableProperty]
    private string _confirmPassword = string.Empty;

    [ObservableProperty]
    private string _currentCredentialForPin = string.Empty;

    [ObservableProperty]
    private string _newPin = string.Empty;

    [ObservableProperty]
    private string _confirmPin = string.Empty;

    [ObservableProperty]
    private bool _requireCurrentCredentialForPin;

    [ObservableProperty]
    private string? _statusMessage;

    [ObservableProperty]
    private string? _errorMessage;

    public string WindowsHelloToggleLabel => IsWindowsHelloEnabled ? "Disable Windows Hello" : "Enable Windows Hello";
    public bool CanToggleWindowsHello => CanEnableWindowsHello || IsWindowsHelloEnabled;
    public string AndroidCompanionToggleLabel => IsAndroidBiometricEnabled ? "Disable Companion Unlock" : "Enable Companion Unlock";
    public bool CanToggleAndroidBiometric => IsPasswordConfigured || IsAndroidBiometricEnabled;

    partial void OnIsWindowsHelloEnabledChanged(bool value)
    {
        OnPropertyChanged(nameof(WindowsHelloToggleLabel));
        OnPropertyChanged(nameof(CanToggleWindowsHello));
    }

    partial void OnCanEnableWindowsHelloChanged(bool value) => OnPropertyChanged(nameof(CanToggleWindowsHello));

    partial void OnIsAndroidBiometricEnabledChanged(bool value)
    {
        OnPropertyChanged(nameof(AndroidCompanionToggleLabel));
        OnPropertyChanged(nameof(CanToggleAndroidBiometric));
    }

    partial void OnIsPasswordConfiguredChanged(bool value) => OnPropertyChanged(nameof(CanToggleAndroidBiometric));

    [RelayCommand]
    public async Task LoadAsync(CancellationToken cancellationToken = default)
    {
        ErrorMessage = null;
        AuthenticationStatusSummary summary = await authenticationService.GetStatusAsync(cancellationToken).ConfigureAwait(true);

        IsPasswordConfigured = summary.IsPasswordConfigured;
        IsPinConfigured = summary.IsPinConfigured;
        IsPinEnabled = summary.IsPinEnabled;
        IsWindowsHelloEnabled = summary.IsWindowsHelloEnabled;
        IsAndroidBiometricEnabled = summary.IsAndroidBiometricEnabled;
        ActivePairedDeviceCount = summary.ActivePairedDeviceCount;
        RequireCurrentCredentialForPin = summary.IsPasswordConfigured || summary.IsPinConfigured;

        CanEnableWindowsHello = summary.WindowsHelloAvailability == WindowsHelloAvailability.Available;
        WindowsHelloStatusText = summary.WindowsHelloAvailability switch
        {
            WindowsHelloAvailability.Available => IsWindowsHelloEnabled
                ? "Windows Hello is available and enabled."
                : "Windows Hello is available on this PC (currently disabled).",
            WindowsHelloAvailability.NotConfiguredForUser =>
                "Windows Hello is supported on this PC, but no Windows Hello PIN/biometric is set up in Windows Settings.",
            WindowsHelloAvailability.DeviceNotPresent =>
                "No compatible Windows Hello biometric/credential device detected.",
            WindowsHelloAvailability.DisabledByPolicy =>
                "Windows Hello is disabled by system policy.",
            _ => $"Windows Hello status: {summary.WindowsHelloAvailability}."
        };

        await LoadPairedDevicesAsync(cancellationToken).ConfigureAwait(true);
        await RefreshTransportStatusAsync(cancellationToken).ConfigureAwait(true);
    }

    [RelayCommand]
    public async Task SavePasswordAsync(CancellationToken cancellationToken = default)
    {
        ErrorMessage = null;
        StatusMessage = null;

        if (!string.Equals(NewPassword, ConfirmPassword, StringComparison.Ordinal))
        {
            ErrorMessage = "New password and confirmation do not match.";
            return;
        }

        try
        {
            await authenticationService
                .SetPasswordAsync(NewPassword, IsPasswordConfigured ? CurrentPassword : null, cancellationToken)
                .ConfigureAwait(true);

            StatusMessage = IsPasswordConfigured
                ? "BioLock password updated successfully."
                : "BioLock password configured successfully.";
            await LoadAsync(cancellationToken).ConfigureAwait(true);
        }
        catch (BioLockSecurityException ex)
        {
            ErrorMessage = ex.Message;
        }
        finally
        {
            CurrentPassword = string.Empty;
            NewPassword = string.Empty;
            ConfirmPassword = string.Empty;
        }
    }

    [RelayCommand]
    public async Task SavePinAsync(CancellationToken cancellationToken = default)
    {
        ErrorMessage = null;
        StatusMessage = null;

        if (!string.Equals(NewPin, ConfirmPin, StringComparison.Ordinal))
        {
            ErrorMessage = "New PIN and confirmation do not match.";
            return;
        }

        try
        {
            await authenticationService
                .SetPinAsync(NewPin, RequireCurrentCredentialForPin ? CurrentCredentialForPin : null, cancellationToken)
                .ConfigureAwait(true);

            StatusMessage = IsPinConfigured
                ? "BioLock PIN updated successfully."
                : "BioLock PIN configured successfully.";
            await LoadAsync(cancellationToken).ConfigureAwait(true);
        }
        catch (BioLockSecurityException ex)
        {
            ErrorMessage = ex.Message;
        }
        finally
        {
            CurrentCredentialForPin = string.Empty;
            NewPin = string.Empty;
            ConfirmPin = string.Empty;
        }
    }

    [RelayCommand]
    public async Task DisablePinAsync(CancellationToken cancellationToken = default)
    {
        ErrorMessage = null;
        StatusMessage = null;

        bool confirmed = await confirmationDialogService.ConfirmAsync(
            "Disable BioLock PIN?",
            "Quick PIN unlock will be disabled. You will need your BioLock password or Windows Hello to unlock protected applications.",
            "Disable PIN",
            isDestructive: true).ConfigureAwait(true);
        if (!confirmed)
        {
            return;
        }

        try
        {
            await authenticationService.DisablePinAsync(CurrentCredentialForPin, cancellationToken).ConfigureAwait(true);
            StatusMessage = "BioLock PIN disabled.";
            await LoadAsync(cancellationToken).ConfigureAwait(true);
        }
        catch (BioLockSecurityException ex)
        {
            ErrorMessage = ex.Message;
        }
        finally
        {
            CurrentCredentialForPin = string.Empty;
        }
    }

    [RelayCommand]
    public async Task ToggleWindowsHelloAsync(CancellationToken cancellationToken = default)
    {
        ErrorMessage = null;
        StatusMessage = null;

        try
        {
            bool nextState = !IsWindowsHelloEnabled;
            await authenticationService.SetWindowsHelloEnabledAsync(nextState, cancellationToken).ConfigureAwait(true);
            StatusMessage = nextState ? "Windows Hello enabled." : "Windows Hello disabled.";
            await LoadAsync(cancellationToken).ConfigureAwait(true);
        }
        catch (BioLockSecurityException ex)
        {
            ErrorMessage = ex.Message;
        }
    }

    [RelayCommand]
    public async Task TestUnlockPromptAsync(CancellationToken cancellationToken = default)
    {
        ErrorMessage = null;
        StatusMessage = null;
        bool verified = await unlockPromptService.PromptForUnlockAsync("BioLock Test", cancellationToken).ConfigureAwait(true);
        StatusMessage = verified
            ? "Unlock verification succeeded."
            : "Unlock prompt was canceled or did not verify.";
    }

    [RelayCommand]
    public async Task ToggleAndroidBiometricAsync(CancellationToken cancellationToken = default)
    {
        ErrorMessage = null;
        StatusMessage = null;

        try
        {
            bool nextState = !IsAndroidBiometricEnabled;
            await authenticationService.SetAndroidBiometricEnabledAsync(nextState, cancellationToken).ConfigureAwait(true);
            StatusMessage = nextState
                ? "Android Companion biometric unlock enabled."
                : "Android Companion biometric unlock disabled.";
            await LoadAsync(cancellationToken).ConfigureAwait(true);
        }
        catch (BioLockSecurityException ex)
        {
            ErrorMessage = ex.Message;
        }
    }

    [RelayCommand]
    public async Task StartCompanionPairingAsync(CancellationToken cancellationToken = default)
    {
        ErrorMessage = null;
        StatusMessage = null;

        IpcResponse response = await ipcClient.SendAsync(
            IpcRequest.Create(IpcCommandType.StartCompanionPairing),
            TimeSpan.FromSeconds(5),
            cancellationToken).ConfigureAwait(true);

        if (!response.Succeeded || string.IsNullOrWhiteSpace(response.PayloadJson))
        {
            ErrorMessage = response.Message ?? "Start BioLock Agent from the Dashboard to pair an Android device.";
            return;
        }

        CompanionPairingSessionState? state = JsonSerializer.Deserialize<CompanionPairingSessionState>(response.PayloadJson);
        if (state is null)
        {
            ErrorMessage = "Failed to read pairing session from BioLock Agent.";
            return;
        }

        ApplyPairingState(state);
        StartPairingPolling();
    }

    [RelayCommand]
    public async Task RefreshPairingStatusAsync(CancellationToken cancellationToken = default)
    {
        IpcResponse response = await ipcClient.SendAsync(
            IpcRequest.Create(IpcCommandType.GetCompanionPairingStatus),
            TimeSpan.FromSeconds(5),
            cancellationToken).ConfigureAwait(true);

        if (!response.Succeeded || string.IsNullOrWhiteSpace(response.PayloadJson))
        {
            return;
        }

        CompanionPairingSessionState? state = JsonSerializer.Deserialize<CompanionPairingSessionState>(response.PayloadJson);
        if (state is not null)
        {
            ApplyPairingState(state);
        }
    }

    [RelayCommand]
    public async Task ApproveCompanionPairingAsync(CancellationToken cancellationToken = default)
    {
        ErrorMessage = null;
        StatusMessage = null;

        IpcResponse response = await ipcClient.SendAsync(
            IpcRequest.Create(IpcCommandType.ApproveCompanionPairing),
            TimeSpan.FromSeconds(5),
            cancellationToken).ConfigureAwait(true);

        if (!response.Succeeded)
        {
            ErrorMessage = response.Message ?? "Could not approve companion pairing.";
            return;
        }

        StopPairingPolling();
        if (!string.IsNullOrWhiteSpace(response.PayloadJson))
        {
            CompanionPairingSessionState? state = JsonSerializer.Deserialize<CompanionPairingSessionState>(response.PayloadJson);
            if (state is not null)
            {
                ApplyPairingState(state);
            }
        }

        StatusMessage = response.Message ?? "Android companion device paired.";
        await LoadAsync(cancellationToken).ConfigureAwait(true);
    }

    [RelayCommand]
    public async Task CancelCompanionPairingAsync(CancellationToken cancellationToken = default)
    {
        StopPairingPolling();
        await ipcClient.SendAsync(
            IpcRequest.Create(IpcCommandType.CancelCompanionPairing),
            TimeSpan.FromSeconds(3),
            cancellationToken).ConfigureAwait(true);

        _pairingExpiresAtUtc = null;
        _lastRenderedQrPayload = string.Empty;
        PairingQrImage = null;
        IsPairingActive = false;
        HasPairingSessionVisible = false;
        IsPairingExpired = false;
        IsAwaitingPhoneConnection = false;
        IsAwaitingDesktopApproval = false;
        PairingCountdownText = string.Empty;
        PairingConfirmationCode = string.Empty;
        PendingPairingDeviceText = string.Empty;
        PendingPairingFingerprintText = string.Empty;
        PairingQrPayloadText = string.Empty;
        PairingSessionMessage = string.Empty;
    }

    [RelayCommand]
    public async Task RevokePairedDeviceAsync(PairedDeviceSummary? device, CancellationToken cancellationToken = default)
    {
        if (device is null || device.TrustStatus == DeviceTrustStatus.Revoked)
        {
            return;
        }

        bool confirmed = await confirmationDialogService.ConfirmAsync(
            $"Revoke '{device.DeviceName}'?",
            "This Android device will immediately lose permission to unlock BioLock applications.",
            "Revoke Device",
            isDestructive: true).ConfigureAwait(true);
        if (!confirmed)
        {
            return;
        }

        await companionDeviceService.RevokeDeviceAsync(device.Id, cancellationToken).ConfigureAwait(true);
        StatusMessage = $"Revoked companion device '{device.DeviceName}'.";
        await LoadAsync(cancellationToken).ConfigureAwait(true);
    }

    [RelayCommand]
    public async Task RemovePairedDeviceAsync(PairedDeviceSummary? device, CancellationToken cancellationToken = default)
    {
        if (device is null)
        {
            return;
        }

        bool confirmed = await confirmationDialogService.ConfirmAsync(
            $"Remove '{device.DeviceName}'?",
            "Removes this paired Android device record from BioLock.",
            "Remove",
            isDestructive: true).ConfigureAwait(true);
        if (!confirmed)
        {
            return;
        }

        await companionDeviceService.RemoveDeviceAsync(device.Id, cancellationToken).ConfigureAwait(true);
        StatusMessage = $"Removed companion device '{device.DeviceName}'.";
        await LoadAsync(cancellationToken).ConfigureAwait(true);
    }

    private async Task LoadPairedDevicesAsync(CancellationToken cancellationToken)
    {
        IReadOnlyList<PairedDeviceSummary> devices = await companionDeviceService
            .GetPairedDevicesAsync(cancellationToken)
            .ConfigureAwait(true);

        PairedDevices.Clear();
        foreach (PairedDeviceSummary d in devices)
        {
            PairedDevices.Add(d);
        }

        int activeCount = devices.Count(d => d.TrustStatus == DeviceTrustStatus.Active);
        ActivePairedDeviceCount = activeCount;
        CompanionStatusText = activeCount == 0
            ? "No active Android companion devices paired yet."
            : IsAndroidBiometricEnabled
                ? $"{activeCount} active companion device(s) paired and enabled for biometric unlock."
                : $"{activeCount} active companion device(s) paired (companion unlock currently disabled).";
    }

    private async Task RefreshTransportStatusAsync(CancellationToken cancellationToken)
    {
        IpcResponse response = await ipcClient.SendAsync(
            IpcRequest.Create(IpcCommandType.GetCompanionTransportStatus),
            TimeSpan.FromSeconds(2),
            cancellationToken).ConfigureAwait(true);

        if (!response.Succeeded || string.IsNullOrWhiteSpace(response.PayloadJson))
        {
            CompanionTransportText = "BioLock Agent offline — start the Agent on the Dashboard to pair or receive companion unlocks.";
            return;
        }

        CompanionTransportStatus? transport = JsonSerializer.Deserialize<CompanionTransportStatus>(response.PayloadJson);
        if (transport is null)
        {
            CompanionTransportText = "Companion listener status unavailable.";
            return;
        }

        string addresses = transport.LocalAddresses.Count > 0
            ? string.Join(", ", transport.LocalAddresses)
            : "127.0.0.1";
        CompanionTransportText = transport.IsListening
            ? transport.HasUsableLanAddress
                ? $"TLS listener active on {addresses} : {transport.ListenPort} (Host ID {transport.HostId})"
                : $"Listening on {addresses} : {transport.ListenPort} — connect to Wi-Fi/LAN so your phone can reach this PC."
            : string.IsNullOrWhiteSpace(transport.LastError)
                ? $"Companion TLS listener is stopped (configured port {transport.ListenPort})."
                : transport.LastError;
    }

    private void ApplyPairingState(CompanionPairingSessionState state)
    {
        IsPairingActive = state.Stage is CompanionPairingStage.AwaitingPhoneConnection or CompanionPairingStage.AwaitingDesktopApproval;
        IsPairingExpired = state.Stage == CompanionPairingStage.Expired;
        HasPairingSessionVisible = IsPairingActive || IsPairingExpired;
        IsAwaitingPhoneConnection = state.Stage == CompanionPairingStage.AwaitingPhoneConnection;
        IsAwaitingDesktopApproval = state.Stage == CompanionPairingStage.AwaitingDesktopApproval;
        _pairingExpiresAtUtc = state.ExpiresAtUtc;

        PairingHostNameText = state.HostName;
        PairingHostIdText = state.HostId;
        PairingCertFingerprintText = string.IsNullOrWhiteSpace(state.ServerCertFingerprint)
            ? string.Empty
            : state.ServerCertFingerprint[..Math.Min(16, state.ServerCertFingerprint.Length)];
        PairingHostAddressText = state.HostAddresses.Count > 0
            ? string.Join(", ", state.HostAddresses)
            : "127.0.0.1";
        PairingPortText = state.ListenPort.ToString(CultureInfo.InvariantCulture);
        PairingTokenText = state.PairingToken;
        PairingQrPayloadText = state.QrPayloadJson;
        PairingConfirmationCode = state.ConfirmationCode ?? string.Empty;
        PendingPairingDeviceText = string.IsNullOrWhiteSpace(state.PendingDeviceName)
            ? string.Empty
            : $"{state.PendingDeviceName} ({state.PendingDeviceIdentifier})";
        PendingPairingFingerprintText = state.PendingPublicKeyFingerprint ?? string.Empty;
        PairingSessionMessage = state.Message ?? string.Empty;

        PairingConnectionStatusText = state.Stage switch
        {
            CompanionPairingStage.AwaitingPhoneConnection => "Awaiting QR Scan",
            CompanionPairingStage.AwaitingDesktopApproval => "Phone Connected — Confirm Code",
            CompanionPairingStage.Approved => "Paired Successfully",
            CompanionPairingStage.Expired => "QR Code Expired",
            CompanionPairingStage.Canceled => "Canceled",
            _ => "Idle"
        };

        PairingNetworkGuidanceText = state.HasUsableLanAddress
            ? $"Ensure your Android phone is on the same Wi-Fi/LAN as this PC and Windows Defender Firewall allows inbound TCP port {state.ListenPort}."
            : "No active Wi-Fi or Ethernet LAN IPv4 address detected. Connect this PC to Wi-Fi/Ethernet, then click Regenerate QR.";

        if (IsAwaitingPhoneConnection && !string.IsNullOrWhiteSpace(state.QrPayloadJson))
        {
            if (!string.Equals(_lastRenderedQrPayload, state.QrPayloadJson, StringComparison.Ordinal))
            {
                QrCodeMatrix matrix = QrCodeGenerator.Generate(state.QrPayloadJson);
                PairingQrImage = QrCodeImageRenderer.Render(matrix, targetPixelSize: 240);
                _lastRenderedQrPayload = state.QrPayloadJson;
            }
        }
        else
        {
            PairingQrImage = null;
            _lastRenderedQrPayload = string.Empty;
        }

        UpdatePairingCountdown();

        if (!IsPairingActive)
        {
            StopPairingPolling();
            if (state.Stage == CompanionPairingStage.Expired)
            {
                ErrorMessage = state.Message;
            }
            else if (state.Stage == CompanionPairingStage.Approved)
            {
                HasPairingSessionVisible = false;
            }
        }
    }

    private void UpdatePairingCountdown()
    {
        if (_pairingExpiresAtUtc is not { } expiresAt || !IsPairingActive)
        {
            PairingCountdownText = IsPairingExpired ? "Expired" : string.Empty;
            return;
        }

        TimeSpan remaining = expiresAt - timeProvider.GetUtcNow();
        if (remaining <= TimeSpan.Zero)
        {
            PairingCountdownText = "Expired";
            IsPairingExpired = true;
            IsPairingActive = false;
            IsAwaitingPhoneConnection = false;
            PairingQrImage = null;
            PairingConnectionStatusText = "QR Code Expired";
            PairingSessionMessage = "Pairing QR code expired. Click Regenerate QR to create a fresh code.";
            StopPairingPolling();
            return;
        }

        int totalSeconds = Math.Max(0, (int)Math.Ceiling(remaining.TotalSeconds));
        PairingCountdownText = $"Expires in {totalSeconds / 60:00}:{totalSeconds % 60:00}";
    }

    private void StartPairingPolling()
    {
        StopPairingPolling();
        _pairingPollCts = new CancellationTokenSource();
        _ = PollPairingLoopAsync(_pairingPollCts.Token);
    }

    private async Task PollPairingLoopAsync(CancellationToken token)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(1));
        try
        {
            while (await timer.WaitForNextTickAsync(token).ConfigureAwait(true))
            {
                UpdatePairingCountdown();
                if (!IsPairingActive)
                {
                    break;
                }
                await RefreshPairingStatusAsync(token).ConfigureAwait(true);
                if (!IsPairingActive)
                {
                    break;
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Expected when pairing ends
        }
    }

    private void StopPairingPolling()
    {
        if (_pairingPollCts is null)
        {
            return;
        }

        _pairingPollCts.Cancel();
        _pairingPollCts.Dispose();
        _pairingPollCts = null;
    }

    public void Dispose() => StopPairingPolling();
}
