using BioLock.Core.Interfaces;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Xunit;

namespace BioLock.Agent.Tests;

public sealed class AgentFoundationTests : IDisposable
{
    private readonly string _tempDir;
    private readonly string _dbPath;

    public AgentFoundationTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"BioLock_AgentTests_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
        _dbPath = Path.Combine(_tempDir, "agent_test.db");
    }

    [Fact]
    public async Task BuildHost_ResolvesAllCoreServicesAndMigratesDatabase()
    {
        using IHost host = AgentHost.BuildHost([], _dbPath);
        await AgentHost.InitializeDatabaseAsync(host.Services);

        using IServiceScope scope = host.Services.CreateScope();
        Assert.NotNull(scope.ServiceProvider.GetRequiredService<ISecretProtector>());
        Assert.NotNull(scope.ServiceProvider.GetRequiredService<IPasswordHasher>());
        Assert.NotNull(scope.ServiceProvider.GetRequiredService<IProtectedApplicationRepository>());
        Assert.NotNull(scope.ServiceProvider.GetRequiredService<IProcessInspector>());
        Assert.NotNull(scope.ServiceProvider.GetRequiredService<IEnforcementEngine>());
        Assert.NotNull(scope.ServiceProvider.GetRequiredService<IWindowsInputMonitor>());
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
