using System.Text;
using BioLock.Core.Exceptions;
using BioLock.Core.Models;
using BioLock.Security.CredentialStorage;
using BioLock.Security.Cryptography;
using Xunit;

namespace BioLock.Security.Tests;

public sealed class CryptographyFoundationTests
{
    [Fact]
    public void DpapiSecretProtector_RoundTripsAndRejectsTamperedData()
    {
        var protector = new DpapiSecretProtector();
        byte[] secret = Encoding.UTF8.GetBytes("BioLockVerifierMaterial");

        byte[] protectedBytes = protector.Protect(secret);
        byte[] unprotected = protector.Unprotect(protectedBytes);
        Assert.Equal(secret, unprotected);

        protectedBytes[^1] ^= 0xFF;
        Assert.Throws<BioLockSecurityException>(() => protector.Unprotect(protectedBytes));
    }

    [Fact]
    public void DpapiSecretProtector_RejectsMismatchedOptionalEntropy()
    {
        var protector = new DpapiSecretProtector();
        byte[] secret = [1, 2, 3, 4, 5];
        byte[] protectedBytes = protector.Protect(secret, "purpose-a"u8);

        Assert.Throws<BioLockSecurityException>(() => protector.Unprotect(protectedBytes, "purpose-b"u8));
    }

    [Fact]
    public void Pbkdf2PasswordHasher_UsesUniqueSaltsAndVerifiesCorrectly()
    {
        var hasher = new Pbkdf2PasswordHasher();
        HashedSecret h1 = hasher.HashSecret("Correct-Horse-Battery-Staple!", iterations: 100_000);
        HashedSecret h2 = hasher.HashSecret("Correct-Horse-Battery-Staple!", iterations: 100_000);

        Assert.NotEqual(h1.Salt, h2.Salt);
        Assert.NotEqual(h1.Hash, h2.Hash);
        Assert.True(hasher.VerifySecret("Correct-Horse-Battery-Staple!", h1));
        Assert.False(hasher.VerifySecret("wrong-password", h1));
    }

    [Fact]
    public void Pbkdf2PasswordHasher_RejectsWeakIterationCount()
    {
        var hasher = new Pbkdf2PasswordHasher();
        Assert.Throws<BioLockSecurityException>(() => hasher.HashSecret("secret", iterations: 10_000));
    }
}
