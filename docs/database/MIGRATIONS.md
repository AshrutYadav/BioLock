# Database Migrations Guide

Migrations are managed in `src/windows/BioLock.Storage/Migrations/` using `BioLockDbContext` and `DesignTimeDbContextFactory`.

## Generating a New Migration
```powershell
dotnet ef migrations add <MigrationName> `
  --project src/windows/BioLock.Storage/BioLock.Storage.csproj `
  --startup-project src/windows/BioLock.Storage/BioLock.Storage.csproj `
  --output-dir Migrations
```

## Runtime Application
Both `BioLock.Agent` (`AgentHost.InitializeDatabaseAsync`) and `BioLock.Desktop` (`App.OnStartup`) apply pending migrations automatically at startup via `Database.MigrateAsync()`.
