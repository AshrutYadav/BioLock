using BioLock.Core.Exceptions;

namespace BioLock.Security.Authentication;

public static class CredentialPolicyValidator
{
    public const int MinPasswordLength = 8;
    public const int MaxPasswordLength = 128;
    public const int MinPinLength = 4;
    public const int MaxPinLength = 12;

    public static void ValidatePassword(string? password)
    {
        if (string.IsNullOrWhiteSpace(password))
        {
            throw new BioLockSecurityException("Password cannot be empty or whitespace.");
        }

        if (password.Length < MinPasswordLength)
        {
            throw new BioLockSecurityException($"Password must be at least {MinPasswordLength} characters long.");
        }

        if (password.Length > MaxPasswordLength)
        {
            throw new BioLockSecurityException($"Password cannot exceed {MaxPasswordLength} characters.");
        }
    }

    public static void ValidatePin(string? pin)
    {
        if (string.IsNullOrEmpty(pin))
        {
            throw new BioLockSecurityException("PIN cannot be empty.");
        }

        if (pin.Length < MinPinLength || pin.Length > MaxPinLength)
        {
            throw new BioLockSecurityException($"PIN must be between {MinPinLength} and {MaxPinLength} digits.");
        }

        foreach (char c in pin)
        {
            if (c is < '0' or > '9')
            {
                throw new BioLockSecurityException("PIN must contain numeric digits (0-9) only.");
            }
        }

        if (pin.All(c => c == pin[0]))
        {
            throw new BioLockSecurityException("PIN cannot consist of repeated identical digits.");
        }

        if (IsSequential(pin))
        {
            throw new BioLockSecurityException("PIN cannot be a simple ascending or descending digit sequence.");
        }

        if (IsRepeatedTwoDigitPattern(pin))
        {
            throw new BioLockSecurityException("PIN cannot be a trivial repeated pair pattern.");
        }
    }

    private static bool IsSequential(string pin)
    {
        bool ascending = true;
        bool descending = true;

        for (int i = 1; i < pin.Length; i++)
        {
            int diff = pin[i] - pin[i - 1];
            if (diff != 1) ascending = false;
            if (diff != -1) descending = false;
        }

        return ascending || descending;
    }

    private static bool IsRepeatedTwoDigitPattern(string pin)
    {
        if (pin.Length % 2 != 0 || pin.Length < 4)
        {
            return false;
        }

        for (int i = 2; i < pin.Length; i += 2)
        {
            if (pin[i] != pin[0] || pin[i + 1] != pin[1])
            {
                return false;
            }
        }

        return true;
    }
}
