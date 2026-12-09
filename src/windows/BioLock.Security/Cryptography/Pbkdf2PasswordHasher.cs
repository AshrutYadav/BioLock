using System.Security.Cryptography;
using BioLock.Core.Constants;
using BioLock.Core.Exceptions;
using BioLock.Core.Interfaces;
using BioLock.Core.Models;

namespace BioLock.Security.Cryptography;

/// <summary>
/// Derives and verifies secret hashes using PBKDF2-HMAC-SHA256 with constant-time comparison.
/// </summary>
public sealed class Pbkdf2PasswordHasher : IPasswordHasher
{
    public HashedSecret HashSecret(ReadOnlySpan<char> secret, int iterations = BioLockConstants.Pbkdf2Iterations)
    {
        if (secret.IsEmpty)
        {
            throw new BioLockSecurityException("Secret cannot be empty.");
        }

        if (iterations < 100_000)
        {
            throw new BioLockSecurityException($"PBKDF2 iteration count ({iterations}) is below the minimum security floor.");
        }

        byte[] salt = RandomNumberGenerator.GetBytes(BioLockConstants.SaltByteLength);
        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(
            secret,
            salt,
            iterations,
            HashAlgorithmName.SHA256,
            BioLockConstants.HashByteLength);

        return new HashedSecret(hash, salt, iterations);
    }

    public bool VerifySecret(ReadOnlySpan<char> secret, HashedSecret expected)
    {
        ArgumentNullException.ThrowIfNull(expected);

        if (secret.IsEmpty || expected.Salt.Length == 0 || expected.Hash.Length == 0 || expected.Iterations < 100_000)
        {
            return false;
        }

        byte[] computed = Rfc2898DeriveBytes.Pbkdf2(
            secret,
            expected.Salt,
            expected.Iterations,
            HashAlgorithmName.SHA256,
            expected.Hash.Length);

        try
        {
            return CryptographicOperations.FixedTimeEquals(computed, expected.Hash);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(computed);
        }
    }
}
