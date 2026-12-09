using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using BioLock.Core.Constants;
using BioLock.Core.Interfaces;

namespace BioLock.Security.Companion;

/// <summary>
/// Provides a per-host self-signed ECDSA P-256 TLS server certificate (protected at rest with Windows DPAPI)
/// whose SHA-256 fingerprint is advertised in pairing QR payloads for client certificate pinning.
/// </summary>
public sealed class CompanionTlsCertificateProvider : IDisposable
{
    private const string CompanionCertFileName = "companion-tls.dat";
    private const string PfxPassword = "BioLock-Local-Companion-TLS-v1";
    private static readonly byte[] DpapiEntropy = Encoding.UTF8.GetBytes("BioLock.CompanionTls.v1");

    private readonly ISecretProtector _secretProtector;
    private readonly Lock _gate = new();
    private string? _storagePath;
    private X509Certificate2? _certificate;
    private string? _fingerprintSha256;

    public CompanionTlsCertificateProvider(ISecretProtector secretProtector, string? dataDirectory = null)
    {
        ArgumentNullException.ThrowIfNull(secretProtector);
        _secretProtector = secretProtector;
        ConfigureDataDirectory(dataDirectory);
    }

    public void ConfigureDataDirectory(string? dataDirectory)
    {
        lock (_gate)
        {
            string? resolvedDir = string.IsNullOrWhiteSpace(dataDirectory)
                ? null
                : Path.GetFullPath(dataDirectory);

            if (resolvedDir is null && _storagePath is null)
            {
                string defaultDir = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                    BioLockConstants.LocalDataDirectoryName);
                _storagePath = Path.Combine(defaultDir, CompanionCertFileName);
            }
            else if (resolvedDir is not null)
            {
                string nextPath = Path.Combine(resolvedDir, CompanionCertFileName);
                if (!string.Equals(_storagePath, nextPath, StringComparison.OrdinalIgnoreCase))
                {
                    _storagePath = nextPath;
                    _certificate?.Dispose();
                    _certificate = null;
                    _fingerprintSha256 = null;
                }
            }
        }
    }

    public string GetCertificateFingerprintSha256()
    {
        EnsureLoaded();
        return _fingerprintSha256!;
    }

    public X509Certificate2 GetOrCreateCertificate()
    {
        EnsureLoaded();
        return _certificate!;
    }

    private void EnsureLoaded()
    {
        lock (_gate)
        {
            if (_certificate is not null && _certificate.NotAfter > DateTime.UtcNow.AddDays(30))
            {
                return;
            }

            if (_storagePath is not null && File.Exists(_storagePath))
            {
                try
                {
                    byte[] protectedPfx = File.ReadAllBytes(_storagePath);
                    byte[] pfxBytes = _secretProtector.Unprotect(protectedPfx, DpapiEntropy);
                    try
                    {
                        X509Certificate2 loaded = X509CertificateLoader.LoadPkcs12(
                            pfxBytes,
                            PfxPassword,
                            X509KeyStorageFlags.UserKeySet);
                        if (loaded.NotAfter > DateTime.UtcNow.AddDays(30))
                        {
                            _certificate?.Dispose();
                            _certificate = loaded;
                            _fingerprintSha256 = Convert.ToHexString(SHA256.HashData(loaded.RawData));
                            return;
                        }
                        loaded.Dispose();
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(pfxBytes);
                    }
                }
                catch (Exception ex) when (ex is CryptographicException or IOException or UnauthorizedAccessException)
                {
                    // Regenerate a fresh certificate below if persisted material cannot be loaded.
                }
            }

            byte[] createdPfx = CreateSelfSignedPfxBytes();
            try
            {
                X509Certificate2 fresh = X509CertificateLoader.LoadPkcs12(
                    createdPfx,
                    PfxPassword,
                    X509KeyStorageFlags.UserKeySet);

                if (_storagePath is not null)
                {
                    try
                    {
                        string? dir = Path.GetDirectoryName(_storagePath);
                        if (!string.IsNullOrWhiteSpace(dir))
                        {
                            Directory.CreateDirectory(dir);
                        }
                        byte[] sealedPfx = _secretProtector.Protect(createdPfx, DpapiEntropy);
                        File.WriteAllBytes(_storagePath, sealedPfx);
                    }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException)
                    {
                        // Keep running with the valid in-session certificate even if persistence fails.
                    }
                }

                _certificate?.Dispose();
                _certificate = fresh;
                _fingerprintSha256 = Convert.ToHexString(SHA256.HashData(fresh.RawData));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(createdPfx);
            }
        }
    }

    private static byte[] CreateSelfSignedPfxBytes()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest(
            $"CN=BioLock-Companion-{Environment.MachineName}",
            ecdsa,
            HashAlgorithmName.SHA256);

        request.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(
            new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(
            new X509EnhancedKeyUsageExtension(
                new OidCollection { new("1.3.6.1.5.5.7.3.1") }, // Server Authentication
                true));

        DateTimeOffset now = DateTimeOffset.UtcNow;
        using X509Certificate2 rawCert = request.CreateSelfSigned(now.AddMinutes(-5), now.AddYears(5));
        return rawCert.Export(X509ContentType.Pfx, PfxPassword);
    }

    public void Dispose()
    {
        lock (_gate)
        {
            _certificate?.Dispose();
            _certificate = null;
        }
    }
}
