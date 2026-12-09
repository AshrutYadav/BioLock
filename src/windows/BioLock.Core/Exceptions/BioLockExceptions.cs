namespace BioLock.Core.Exceptions;

public class BioLockException : Exception
{
    public BioLockException()
    {
    }

    public BioLockException(string message)
        : base(message)
    {
    }

    public BioLockException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

public sealed class BioLockSecurityException : BioLockException
{
    public BioLockSecurityException()
    {
    }

    public BioLockSecurityException(string message)
        : base(message)
    {
    }

    public BioLockSecurityException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

public sealed class BioLockStorageException : BioLockException
{
    public BioLockStorageException()
    {
    }

    public BioLockStorageException(string message)
        : base(message)
    {
    }

    public BioLockStorageException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

public sealed class BioLockEnforcementException : BioLockException
{
    public BioLockEnforcementException()
    {
    }

    public BioLockEnforcementException(string message)
        : base(message)
    {
    }

    public BioLockEnforcementException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}
