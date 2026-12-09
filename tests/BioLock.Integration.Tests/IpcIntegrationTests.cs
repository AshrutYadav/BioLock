using System.IO.Pipes;
using System.Text.Json;
using BioLock.Agent.Communication;
using BioLock.Core.Enums;
using BioLock.Core.Interfaces;
using BioLock.Desktop.Services;
using BioLock.Protocol.Messages;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Xunit;

namespace BioLock.Integration.Tests;

public sealed class IpcIntegrationTests : IDisposable
{
    private readonly string _tempDir;
    private readonly string _dbPath;

    public IpcIntegrationTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"BioLock_IpcTests_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
        _dbPath = Path.Combine(_tempDir, "ipc_test.db");
    }

    [Fact]
    public async Task DesktopClient_RoundTripsCommandsWithAgentDispatcherOverKernelPipes()
    {
        using IHost agentHost = Agent.AgentHost.BuildHost([], _dbPath);
        await Agent.AgentHost.InitializeDatabaseAsync(agentHost.Services);
        using IServiceScope scope = agentHost.Services.CreateScope();
        IpcCommandDispatcher dispatcher = scope.ServiceProvider.GetRequiredService<IpcCommandDispatcher>();

        IpcResponse ping = await ExecuteRoundTripAsync(dispatcher, IpcRequest.Create(IpcCommandType.Ping));
        Assert.True(ping.Succeeded);
        Assert.Equal("pong", ping.Message);

        IpcResponse status = await ExecuteRoundTripAsync(dispatcher, IpcRequest.Create(IpcCommandType.GetStatus));
        Assert.True(status.Succeeded);
        Assert.False(string.IsNullOrWhiteSpace(status.PayloadJson));

        AgentStatusSnapshot? snapshot = JsonSerializer.Deserialize<AgentStatusSnapshot>(status.PayloadJson!);
        Assert.NotNull(snapshot);
        Assert.True(snapshot.IsRunning);
        Assert.Equal(0, snapshot.ActiveProtectedAppCount);

        IpcResponse badVer = await ExecuteRoundTripAsync(dispatcher, new IpcRequest("9.9", Guid.NewGuid(), IpcCommandType.Ping));
        Assert.False(badVer.Succeeded);
        Assert.Equal("UNSUPPORTED_VERSION", badVer.ErrorCode);

        IpcResponse reload = await ExecuteRoundTripAsync(dispatcher, IpcRequest.Create(IpcCommandType.ReloadPolicies));
        Assert.True(reload.Succeeded);

        IAuthenticationService auth = scope.ServiceProvider.GetRequiredService<IAuthenticationService>();
        await auth.SetPasswordAsync("IpcUnlockSecret!99");
        Guid targetAppId = Guid.NewGuid();

        IpcResponse badSecret = await ExecuteRoundTripAsync(
            dispatcher,
            IpcRequest.Create(
                IpcCommandType.UnlockApplication,
                targetAppId,
                JsonSerializer.Serialize(new UnlockApplicationPayload(targetAppId, AuthenticationMethodType.Password, "WrongSecret!"))));
        Assert.False(badSecret.Succeeded);
        Assert.Equal("AUTH_FAILED", badSecret.ErrorCode);

        IpcResponse spoofedHello = await ExecuteRoundTripAsync(
            dispatcher,
            IpcRequest.Create(
                IpcCommandType.UnlockApplication,
                targetAppId,
                JsonSerializer.Serialize(new UnlockApplicationPayload(targetAppId, AuthenticationMethodType.WindowsHello, WindowsHelloVerifiedByDesktop: true))));
        Assert.False(spoofedHello.Succeeded);
        Assert.Equal("UNAUTHORIZED_IPC_CALLER", spoofedHello.ErrorCode);

        IpcResponse validUnlock = await ExecuteRoundTripAsync(
            dispatcher,
            IpcRequest.Create(
                IpcCommandType.UnlockApplication,
                targetAppId,
                JsonSerializer.Serialize(new UnlockApplicationPayload(targetAppId, AuthenticationMethodType.Password, "IpcUnlockSecret!99"))));
        Assert.True(validUnlock.Succeeded);
    }

    private static async Task<IpcResponse> ExecuteRoundTripAsync(IpcCommandDispatcher dispatcher, IpcRequest request)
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
