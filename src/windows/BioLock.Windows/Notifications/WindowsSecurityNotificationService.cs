using BioLock.Core.Interfaces;
using Microsoft.Extensions.Logging;

namespace BioLock.Windows.Notifications;

public sealed record SecurityNotificationMessage(string Title, string Message, DateTimeOffset TimestampUtc);

/// <summary>
/// Delivers local security notifications to registered UI subscribers and structured logs without exposing secrets.
/// </summary>
public sealed partial class WindowsSecurityNotificationService(
    TimeProvider timeProvider,
    ILogger<WindowsSecurityNotificationService> logger) : ISecurityNotificationService
{
    public event EventHandler<SecurityNotificationMessage>? NotificationRaised;

    public Task NotifyAsync(string title, string message, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var item = new SecurityNotificationMessage(title, message, timeProvider.GetUtcNow());
        LogSecurityNotification(logger, title, message);
        NotificationRaised?.Invoke(this, item);
        return Task.CompletedTask;
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "Security notification [{Title}]: {Message}")]
    private static partial void LogSecurityNotification(ILogger logger, string title, string message);
}
