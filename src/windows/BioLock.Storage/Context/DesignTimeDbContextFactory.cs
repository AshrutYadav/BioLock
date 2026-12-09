using BioLock.Storage.Database;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;

namespace BioLock.Storage.Context;

/// <summary>
/// Supports EF Core CLI tooling (dotnet ef migrations) without requiring full app host configuration.
/// </summary>
public sealed class DesignTimeDbContextFactory : IDesignTimeDbContextFactory<BioLockDbContext>
{
    public BioLockDbContext CreateDbContext(string[] args)
    {
        var optionsBuilder = new DbContextOptionsBuilder<BioLockDbContext>();
        optionsBuilder
            .UseSqlite("Data Source=biolock_design.db")
            .AddInterceptors(new SqlitePragmaConnectionInterceptor());

        return new BioLockDbContext(optionsBuilder.Options);
    }
}
