using BioLock.LogonService;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

HostApplicationBuilder builder = Host.CreateApplicationBuilder(args);
builder.Logging.ClearProviders();
builder.Logging.AddConsole();
builder.Logging.AddDebug();

builder.Services.AddSingleton<LogonConfigStore>();
builder.Services.AddSingleton<LogonPipeServer>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<LogonPipeServer>());
builder.Services.AddHostedService<LogonCompanionListener>();

using IHost host = builder.Build();

if (args.Contains("--console", StringComparer.OrdinalIgnoreCase) || Environment.UserInteractive)
{
    await host.RunAsync().ConfigureAwait(false);
}
else
{
    if (!WindowsServiceRunner.TryRunAsService(host))
    {
        await host.RunAsync().ConfigureAwait(false);
    }
}
