using System.Collections.ObjectModel;
using BioLock.Core.Exceptions;
using BioLock.Core.Interfaces;
using BioLock.Core.Models;
using BioLock.Desktop.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace BioLock.Desktop.ViewModels;

public sealed partial class RecoveryViewModel(
    IRecoveryService recoveryService,
    IAuthenticationService authenticationService,
    IConfirmationDialogService confirmationDialogService) : ObservableObject
{
    private Guid? _activeRecoveryKeyId;
    private Guid? _authorizationToken;

    public nint OwnerWindowHandle { get; set; }

    [ObservableProperty]
    private bool _isRecoveryKeyConfigured;

    [ObservableProperty]
    private bool _isRecoveryKeyConfirmed;

    [ObservableProperty]
    private int _remainingBackupCodesCount;

    [ObservableProperty]
    private int _totalBackupCodesCount;

    [ObservableProperty]
    private bool _requiresPasswordToRotate;

    [ObservableProperty]
    private string _currentPasswordForGeneration = string.Empty;

    [ObservableProperty]
    private string? _displayedMasterRecoveryKey;

    [ObservableProperty]
    private bool _hasDisplayedRecoveryMaterial;

    [ObservableProperty]
    private bool _userCheckedSafeStorage;

    [ObservableProperty]
    private string _recoveryKeyInput = string.Empty;

    [ObservableProperty]
    private string _backupCodeInput = string.Empty;

    [ObservableProperty]
    private bool _isWindowsHelloEnabled;

    [ObservableProperty]
    private bool _isRecoveryAuthorized;

    [ObservableProperty]
    private string _authorizedMethodDisplay = string.Empty;

    [ObservableProperty]
    private string _newPassword = string.Empty;

    [ObservableProperty]
    private string _confirmNewPassword = string.Empty;

    [ObservableProperty]
    private bool _rotateRecoveryMaterialOnReset = true;

    [ObservableProperty]
    private string? _statusMessage;

    [ObservableProperty]
    private string? _errorMessage;

    public ObservableCollection<string> DisplayedBackupCodes { get; } = [];

    [RelayCommand]
    public async Task LoadAsync(CancellationToken cancellationToken = default)
    {
        ErrorMessage = null;
        RecoveryStatusSummary status = await recoveryService.GetStatusAsync(cancellationToken).ConfigureAwait(true);
        AuthenticationStatusSummary auth = await authenticationService.GetStatusAsync(cancellationToken).ConfigureAwait(true);

        IsRecoveryKeyConfigured = status.IsRecoveryKeyConfigured;
        IsRecoveryKeyConfirmed = status.IsRecoveryKeyConfirmed;
        RemainingBackupCodesCount = status.RemainingBackupCodesCount;
        TotalBackupCodesCount = status.TotalBackupCodesCount;
        RequiresPasswordToRotate = auth.IsPasswordConfigured && status.IsRecoveryKeyConfigured;
        IsWindowsHelloEnabled = auth.IsWindowsHelloEnabled;
    }

    [RelayCommand]
    public async Task GenerateRecoveryMaterialAsync(CancellationToken cancellationToken = default)
    {
        ErrorMessage = null;
        StatusMessage = null;

        if (RequiresPasswordToRotate)
        {
            bool confirmed = await confirmationDialogService.ConfirmAsync(
                "Rotate Recovery Key & Backup Codes?",
                "Rotating recovery credentials immediately invalidates your previous Master Recovery Key and any unused backup codes.",
                "Rotate Recovery Material",
                isDestructive: true).ConfigureAwait(true);
            if (!confirmed)
            {
                return;
            }
        }

        try
        {
            GeneratedRecoveryMaterial generated = await recoveryService
                .GenerateRecoveryMaterialAsync(RequiresPasswordToRotate ? CurrentPasswordForGeneration : null, cancellationToken)
                .ConfigureAwait(true);

            ShowGeneratedMaterial(generated);
            StatusMessage = "Generated new 256-bit Master Recovery Key and 10 single-use backup codes. Store them offline now.";
            await LoadAsync(cancellationToken).ConfigureAwait(true);
        }
        catch (BioLockSecurityException ex)
        {
            ErrorMessage = ex.Message;
        }
        finally
        {
            CurrentPasswordForGeneration = string.Empty;
        }
    }

    [RelayCommand]
    public async Task ConfirmStoredAsync(CancellationToken cancellationToken = default)
    {
        ErrorMessage = null;
        StatusMessage = null;

        if (!UserCheckedSafeStorage)
        {
            ErrorMessage = "Please check the confirmation box verifying you saved your recovery key and backup codes safely.";
            return;
        }

        if (_activeRecoveryKeyId is { } keyId)
        {
            await recoveryService.ConfirmRecoveryMaterialStoredAsync(keyId, cancellationToken).ConfigureAwait(true);
            StatusMessage = "Safe storage confirmed.";
            ClearDisplayedMaterial();
            await LoadAsync(cancellationToken).ConfigureAwait(true);
        }
    }

    [RelayCommand]
    public void ClearDisplayedMaterial()
    {
        _activeRecoveryKeyId = null;
        DisplayedMasterRecoveryKey = null;
        DisplayedBackupCodes.Clear();
        HasDisplayedRecoveryMaterial = false;
        UserCheckedSafeStorage = false;
    }

    [RelayCommand]
    public async Task AuthorizeWithRecoveryKeyAsync(CancellationToken cancellationToken = default)
    {
        ErrorMessage = null;
        StatusMessage = null;

        RecoveryAuthorizationResult result = await recoveryService
            .AuthorizeWithRecoveryKeyAsync(RecoveryKeyInput, cancellationToken)
            .ConfigureAwait(true);
        RecoveryKeyInput = string.Empty;

        ApplyAuthorizationResult(result);
    }

    [RelayCommand]
    public async Task AuthorizeWithBackupCodeAsync(CancellationToken cancellationToken = default)
    {
        ErrorMessage = null;
        StatusMessage = null;

        RecoveryAuthorizationResult result = await recoveryService
            .AuthorizeWithBackupCodeAsync(BackupCodeInput, cancellationToken)
            .ConfigureAwait(true);
        BackupCodeInput = string.Empty;

        ApplyAuthorizationResult(result);
        await LoadAsync(cancellationToken).ConfigureAwait(true);
    }

    [RelayCommand]
    public async Task AuthorizeWithWindowsHelloAsync(CancellationToken cancellationToken = default)
    {
        ErrorMessage = null;
        StatusMessage = null;

        RecoveryAuthorizationResult result = await recoveryService
            .AuthorizeWithWindowsHelloAsync(OwnerWindowHandle, cancellationToken)
            .ConfigureAwait(true);

        ApplyAuthorizationResult(result);
    }

    [RelayCommand]
    public async Task CompletePasswordResetAsync(CancellationToken cancellationToken = default)
    {
        ErrorMessage = null;
        StatusMessage = null;

        if (_authorizationToken is not { } token)
        {
            ErrorMessage = "Authorize recovery first before setting a new password.";
            return;
        }

        if (!string.Equals(NewPassword, ConfirmNewPassword, StringComparison.Ordinal))
        {
            ErrorMessage = "New password and confirmation do not match.";
            return;
        }

        try
        {
            RecoveryCompletionResult completion = await recoveryService
                .CompletePasswordResetAsync(token, NewPassword, RotateRecoveryMaterialOnReset, cancellationToken)
                .ConfigureAwait(true);

            _authorizationToken = null;
            IsRecoveryAuthorized = false;
            AuthorizedMethodDisplay = string.Empty;

            if (completion.RotatedRecoveryMaterial is not null)
            {
                ShowGeneratedMaterial(completion.RotatedRecoveryMaterial);
            }

            StatusMessage = completion.Message;
            await LoadAsync(cancellationToken).ConfigureAwait(true);
        }
        catch (BioLockSecurityException ex)
        {
            ErrorMessage = ex.Message;
        }
        finally
        {
            NewPassword = string.Empty;
            ConfirmNewPassword = string.Empty;
        }
    }

    public string BuildCopyableRecoveryText()
    {
        if (string.IsNullOrWhiteSpace(DisplayedMasterRecoveryKey))
        {
            return string.Empty;
        }

        var lines = new List<string>
        {
            "BioLock Master Recovery Key (256-bit):",
            DisplayedMasterRecoveryKey,
            string.Empty,
            "BioLock Single-Use Backup Codes:"
        };

        for (int i = 0; i < DisplayedBackupCodes.Count; i++)
        {
            lines.Add($"{i + 1}. {DisplayedBackupCodes[i]}");
        }

        return string.Join(Environment.NewLine, lines);
    }

    private void ShowGeneratedMaterial(GeneratedRecoveryMaterial generated)
    {
        _activeRecoveryKeyId = generated.RecoveryKeyId;
        DisplayedMasterRecoveryKey = generated.MasterRecoveryKey;
        DisplayedBackupCodes.Clear();
        foreach (string code in generated.BackupCodes)
        {
            DisplayedBackupCodes.Add(code);
        }

        UserCheckedSafeStorage = false;
        HasDisplayedRecoveryMaterial = true;
    }

    private void ApplyAuthorizationResult(RecoveryAuthorizationResult result)
    {
        if (result.Succeeded && result.AuthorizationToken is { } token)
        {
            _authorizationToken = token;
            IsRecoveryAuthorized = true;
            AuthorizedMethodDisplay = $"Recovery authorized via {result.MethodUsed}. Set a new BioLock password below.";
            StatusMessage = AuthorizedMethodDisplay;
            return;
        }

        _authorizationToken = null;
        IsRecoveryAuthorized = false;
        ErrorMessage = result.ErrorMessage ?? "Recovery authorization failed.";
    }
}
