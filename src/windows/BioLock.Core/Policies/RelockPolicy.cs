namespace BioLock.Core.Policies;

/// <summary>
/// Evaluates independent automatic relock triggers for a protected application.
/// </summary>
public sealed record RelockPolicy(
    bool RelockOnSessionLock,
    bool RelockOnAppExit,
    TimeSpan? InAppInactivityTimeout,
    TimeSpan? BackgroundInactivityTimeout,
    TimeSpan? SystemInactivityTimeout)
{
    public static RelockPolicy Default { get; } = new(
        RelockOnSessionLock: true,
        RelockOnAppExit: true,
        InAppInactivityTimeout: TimeSpan.FromMinutes(5),
        BackgroundInactivityTimeout: TimeSpan.FromMinutes(5),
        SystemInactivityTimeout: TimeSpan.FromMinutes(5));

    public bool ShouldRelockOnInAppInactivity(TimeSpan idleDuration) =>
        InAppInactivityTimeout is { } limit && limit > TimeSpan.Zero && idleDuration >= limit;

    public bool ShouldRelockOnBackgroundDuration(TimeSpan backgroundDuration) =>
        BackgroundInactivityTimeout is { } limit && limit > TimeSpan.Zero && backgroundDuration >= limit;

    public bool ShouldRelockOnSystemInactivity(TimeSpan systemIdleDuration) =>
        SystemInactivityTimeout is { } limit && limit > TimeSpan.Zero && systemIdleDuration >= limit;
}
