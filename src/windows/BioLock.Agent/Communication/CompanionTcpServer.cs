using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using BioLock.Agent.Enforcement;
using BioLock.Core.Constants;
using BioLock.Security.Companion;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace BioLock.Agent.Communication;

/// <summary>
/// Hosts a TLS-encrypted local-network TCP listener on an unprivileged port for Android companion pairing and unlock.
/// </summary>
public sealed partial class CompanionTcpServer(
    CompanionBroker companionBroker,
    CompanionProtocolProcessor protocolProcessor,
    CompanionTlsCertificateProvider tlsCertificateProvider,
    ProtectionCoordinator coordinator,
    IConfiguration configuration,
    ILogger<CompanionTcpServer> logger) : BackgroundService
{
    public int BoundPort { get; private set; }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (configuration.GetValue("BioLock:DisableCompanionListener", false))
        {
            companionBroker.UpdateTransportState(false, 0, "Companion listener disabled by configuration.");
            return;
        }

        int configuredPort = configuration.GetValue("BioLock:CompanionPort", BioLockConstants.DefaultCompanionPort);
        if (configuredPort < 0)
        {
            companionBroker.UpdateTransportState(false, 0, "Companion listener port disabled.");
            return;
        }

        X509Certificate2 serverCertificate;
        try
        {
            serverCertificate = tlsCertificateProvider.GetOrCreateCertificate();
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            companionBroker.UpdateTransportState(false, configuredPort, $"TLS certificate setup failed: {ex.Message}");
            LogCompanionListenerTlsError(logger, ex);
            return;
        }

        TcpListener listener;
        try
        {
            listener = new TcpListener(IPAddress.Any, configuredPort);
            listener.Start();
            BoundPort = ((IPEndPoint)listener.LocalEndpoint).Port;
            companionBroker.UpdateTransportState(true, BoundPort);
            LogCompanionListenerStarted(logger, BoundPort);
        }
        catch (SocketException ex)
        {
            companionBroker.UpdateTransportState(
                false,
                configuredPort,
                $"Could not listen on port {configuredPort} ({ex.SocketErrorCode}). Check port conflicts or Windows Firewall.");
            LogCompanionListenerBindFailed(logger, configuredPort, ex);
            return;
        }

        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                TcpClient client;
                try
                {
                    client = await listener.AcceptTcpClientAsync(stoppingToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
                {
                    break;
                }
                catch (SocketException ex)
                {
                    LogCompanionAcceptFailed(logger, ex);
                    continue;
                }

                _ = HandleClientAsync(client, serverCertificate, stoppingToken);
            }
        }
        finally
        {
            companionBroker.UpdateTransportState(false, 0);
            listener.Stop();
        }
    }

    private async Task HandleClientAsync(TcpClient client, X509Certificate2 serverCertificate, CancellationToken stoppingToken)
    {
        using (client)
        {
            try
            {
                using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
                timeoutCts.CancelAfter(TimeSpan.FromSeconds(15));

                await using var sslStream = new SslStream(client.GetStream(), leaveInnerStreamOpen: false);
                var authOptions = new SslServerAuthenticationOptions
                {
                    ServerCertificate = serverCertificate,
                    ClientCertificateRequired = false,
                    EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                    CertificateRevocationCheckMode = X509RevocationMode.NoCheck
                };

                await sslStream.AuthenticateAsServerAsync(authOptions, timeoutCts.Token).ConfigureAwait(false);

                await protocolProcessor.HandleStreamAsync(
                    sslStream,
                    (appId, ct) => coordinator.UnlockApplicationAsync(appId, ct),
                    timeoutCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                // Agent stopping
            }
            catch (AuthenticationException ex)
            {
                LogCompanionTlsHandshakeFailed(logger, ex);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                LogCompanionClientError(logger, ex);
            }
        }
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "BioLock Companion TLS listener started on port {Port}")]
    private static partial void LogCompanionListenerStarted(ILogger logger, int port);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Failed to bind BioLock Companion TLS listener on port {Port}")]
    private static partial void LogCompanionListenerBindFailed(ILogger logger, int port, Exception ex);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Failed to initialize Companion TLS certificate")]
    private static partial void LogCompanionListenerTlsError(ILogger logger, Exception ex);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Companion TCP accept failed")]
    private static partial void LogCompanionAcceptFailed(ILogger logger, Exception ex);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Companion TLS handshake failed")]
    private static partial void LogCompanionTlsHandshakeFailed(ILogger logger, Exception ex);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Companion client request failed")]
    private static partial void LogCompanionClientError(ILogger logger, Exception ex);
}
