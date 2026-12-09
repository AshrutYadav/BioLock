using System.Runtime.InteropServices;
using BioLock.Core.Enums;
using BioLock.Core.Interfaces;
using BioLock.Core.Models;
using Microsoft.Extensions.Logging;
using Windows.Foundation;
using Windows.Security.Credentials.UI;

namespace BioLock.Windows.Hello;

/// <summary>
/// Wraps Windows Hello user consent verification via WinRT UserConsentVerifier and desktop HWND interop.
/// </summary>
public sealed partial class WindowsHelloService(ILogger<WindowsHelloService> logger) : IWindowsHelloService
{
    public async Task<WindowsHelloAvailability> CheckAvailabilityAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        try
        {
            UserConsentVerifierAvailability availability = await UserConsentVerifier.CheckAvailabilityAsync();
            return availability switch
            {
                UserConsentVerifierAvailability.Available => WindowsHelloAvailability.Available,
                UserConsentVerifierAvailability.DeviceNotPresent => WindowsHelloAvailability.DeviceNotPresent,
                UserConsentVerifierAvailability.NotConfiguredForUser => WindowsHelloAvailability.NotConfiguredForUser,
                UserConsentVerifierAvailability.DisabledByPolicy => WindowsHelloAvailability.DisabledByPolicy,
                UserConsentVerifierAvailability.DeviceBusy => WindowsHelloAvailability.DeviceBusy,
                _ => WindowsHelloAvailability.Unavailable
            };
        }
        catch (Exception ex) when (ex is COMException or PlatformNotSupportedException or UnauthorizedAccessException)
        {
            LogAvailabilityError(logger, ex.Message);
            return WindowsHelloAvailability.Unavailable;
        }
    }

    public async Task<AuthenticationResult> VerifyAsync(
        nint ownerWindowHandle,
        string promptMessage,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (ownerWindowHandle == 0)
        {
            return AuthenticationResult.Failure(
                AuthenticationMethodType.WindowsHello,
                AuthenticationFailureReason.Unavailable,
                "A visible window handle is required to invoke Windows Hello verification.");
        }

        string message = string.IsNullOrWhiteSpace(promptMessage)
            ? "Verify your identity to unlock BioLock"
            : promptMessage;

        try
        {
            UserConsentVerifierAvailability availability = await UserConsentVerifier.CheckAvailabilityAsync();
            if (availability != UserConsentVerifierAvailability.Available)
            {
                return AuthenticationResult.Failure(
                    AuthenticationMethodType.WindowsHello,
                    AuthenticationFailureReason.Unavailable,
                    $"Windows Hello is not available ({availability}).");
            }

            UserConsentVerificationResult result = await RequestVerificationForWindowAsync(ownerWindowHandle, message);
            return MapVerificationResult(result);
        }
        catch (COMException ex)
        {
            LogVerificationError(logger, ex.HResult, ex.Message);
            return AuthenticationResult.Failure(
                AuthenticationMethodType.WindowsHello,
                AuthenticationFailureReason.Unavailable,
                $"Windows Hello could not complete verification (0x{ex.HResult:X8}).");
        }
        catch (Exception ex) when (ex is PlatformNotSupportedException or TypeInitializationException or InvalidCastException)
        {
            LogAvailabilityError(logger, ex.InnerException?.Message ?? ex.Message);
            return AuthenticationResult.Failure(
                AuthenticationMethodType.WindowsHello,
                AuthenticationFailureReason.Unavailable,
                "Windows Hello verification interface is unavailable in the current session.");
        }
        catch (UnauthorizedAccessException)
        {
            return AuthenticationResult.Failure(
                AuthenticationMethodType.WindowsHello,
                AuthenticationFailureReason.Unavailable,
                "Windows Hello verification was denied access in the current session.");
        }
    }

    private static async Task<UserConsentVerificationResult> RequestVerificationForWindowAsync(nint hwnd, string message)
    {
        return await StartVerificationOperationForWindow(hwnd, message);
    }

    internal static IAsyncOperation<UserConsentVerificationResult> StartVerificationOperationForWindow(nint hwnd, string message) =>
        UserConsentVerifierInterop.RequestVerificationForWindowAsync(hwnd, message);

    private static AuthenticationResult MapVerificationResult(UserConsentVerificationResult result) =>
        result switch
        {
            UserConsentVerificationResult.Verified =>
                AuthenticationResult.Success(AuthenticationMethodType.WindowsHello),
            UserConsentVerificationResult.Canceled =>
                AuthenticationResult.Failure(AuthenticationMethodType.WindowsHello, AuthenticationFailureReason.Canceled, "Windows Hello prompt was canceled."),
            UserConsentVerificationResult.RetriesExhausted =>
                AuthenticationResult.Failure(AuthenticationMethodType.WindowsHello, AuthenticationFailureReason.InvalidCredentials, "Too many failed Windows Hello attempts."),
            UserConsentVerificationResult.DeviceNotPresent or
            UserConsentVerificationResult.NotConfiguredForUser or
            UserConsentVerificationResult.DisabledByPolicy or
            UserConsentVerificationResult.DeviceBusy =>
                AuthenticationResult.Failure(AuthenticationMethodType.WindowsHello, AuthenticationFailureReason.Unavailable, $"Windows Hello unavailable ({result})."),
            _ =>
                AuthenticationResult.Failure(AuthenticationMethodType.WindowsHello, AuthenticationFailureReason.Unavailable, "Windows Hello verification failed.")
        };

    [LoggerMessage(Level = LogLevel.Debug, Message = "Windows Hello availability check failed: {Reason}")]
    private static partial void LogAvailabilityError(ILogger logger, string reason);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Windows Hello verification threw COMException (0x{HResult:X8}): {Reason}")]
    private static partial void LogVerificationError(ILogger logger, int hResult, string reason);
}
