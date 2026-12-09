using BioLock.Core.Policies;
using BioLock.Protocol.Messages;
using BioLock.Protocol.Versioning;
using Xunit;

namespace BioLock.Core.Tests;

public sealed class RelockPolicyAndProtocolTests
{
    [Fact]
    public void RelockPolicy_EvaluatesThreeInactivityTypesIndependently()
    {
        var policy = new RelockPolicy(
            RelockOnSessionLock: true,
            RelockOnAppExit: true,
            InAppInactivityTimeout: TimeSpan.FromMinutes(1),
            BackgroundInactivityTimeout: TimeSpan.FromMinutes(5),
            SystemInactivityTimeout: TimeSpan.FromMinutes(10));

        Assert.True(policy.ShouldRelockOnInAppInactivity(TimeSpan.FromSeconds(60)));
        Assert.False(policy.ShouldRelockOnBackgroundDuration(TimeSpan.FromSeconds(60)));
        Assert.True(policy.ShouldRelockOnBackgroundDuration(TimeSpan.FromMinutes(5)));
        Assert.False(policy.ShouldRelockOnSystemInactivity(TimeSpan.FromMinutes(5)));
        Assert.True(policy.ShouldRelockOnSystemInactivity(TimeSpan.FromMinutes(10)));
    }

    [Fact]
    public void RelockPolicy_NullOrZeroTimeoutDisablesInactivityRelock()
    {
        var policy = new RelockPolicy(false, false, null, TimeSpan.Zero, null);

        Assert.False(policy.ShouldRelockOnInAppInactivity(TimeSpan.FromHours(1)));
        Assert.False(policy.ShouldRelockOnBackgroundDuration(TimeSpan.FromHours(1)));
        Assert.False(policy.ShouldRelockOnSystemInactivity(TimeSpan.FromHours(1)));
    }

    [Fact]
    public void ProtocolMetadata_MatchesCurrentIpcRequestVersion()
    {
        var req = IpcRequest.Create(IpcCommandType.Ping);
        Assert.True(ProtocolMetadata.IsSupportedVersion(req.Version));
        Assert.False(ProtocolMetadata.IsSupportedVersion("99.0"));
    }
}
