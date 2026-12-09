using System.Security.Cryptography;
using BioLock.Core.Exceptions;
using BioLock.Core.Interfaces;

namespace BioLock.Security.CredentialStorage;

/// <summary>
/// Protects local verifier payloads and secrets using Windows DPAPI under the current user scope.
/// </summary>
public sealed class DpapiSecretProtector : ISecretProtector
{
    private static readonly byte[] DefaultPurposeEntropy = "BioLock.DPAPI.v1"u8.ToArray();

    public byte[] Protect(ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> optionalEntropy = default)
    {
        if (plaintext.IsEmpty)
        {
            throw new BioLockSecurityException("Cannot protect an empty secret payload.");
        }

        byte[] entropy = optionalEntropy.IsEmpty ? DefaultPurposeEntropy : optionalEntropy.ToArray();
        try
        {
            return ProtectedData.Protect(plaintext.ToArray(), entropy, DataProtectionScope.CurrentUser);
        }
        catch (CryptographicException ex)
        {
            throw new BioLockSecurityException("DPAPI encryption failed.", ex);
        }
    }

    public byte[] Unprotect(ReadOnlySpan<byte> protectedData, ReadOnlySpan<byte> optionalEntropy = default)
    {
        if (protectedData.IsEmpty)
        {
            throw new BioLockSecurityException("Cannot unprotect an empty payload.");
        }

        byte[] entropy = optionalEntropy.IsEmpty ? DefaultPurposeEntropy : optionalEntropy.ToArray();
        try
        {
            return ProtectedData.Unprotect(protectedData.ToArray(), entropy, DataProtectionScope.CurrentUser);
        }
        catch (CryptographicException ex)
        {
            throw new BioLockSecurityException("DPAPI decryption failed. The secret may be corrupted or belong to another Windows account.", ex);
        }
    }
}
