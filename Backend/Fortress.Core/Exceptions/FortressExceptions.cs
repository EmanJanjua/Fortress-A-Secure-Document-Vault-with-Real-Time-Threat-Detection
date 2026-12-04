namespace Fortress.Core.Exceptions;

/// <summary>
/// Base exception for all Fortress security and domain exceptions.
/// Demonstrates OOP Exception Hierarchy and centralized error handling.
/// </summary>
public class FortressException : Exception
{
    public FortressException(string message) : base(message) { }
    public FortressException(string message, Exception innerException) : base(message, innerException) { }
}

public class AccessDeniedException : FortressException
{
    public string RequiredPermission { get; }
    public string? Resource { get; }

    public AccessDeniedException(string message, string requiredPermission = "", string? resource = null)
        : base(message)
    {
        RequiredPermission = requiredPermission;
        Resource = resource;
    }
}

public class AccountLockedException : FortressException
{
    public int UserId { get; }
    public int ThreatScore { get; }
    public DateTime? LockoutExpiresAt { get; }

    public AccountLockedException(string message, int userId = 0, int threatScore = 0, DateTime? lockoutExpiresAt = null)
        : base(message)
    {
        UserId = userId;
        ThreatScore = threatScore;
        LockoutExpiresAt = lockoutExpiresAt;
    }
}

public class OtpExpiredException : FortressException
{
    public OtpExpiredException(string message = "The provided OTP has expired. Please request a new code.")
        : base(message) { }
}

public class OtpInvalidException : FortressException
{
    public int AttemptsRemaining { get; }

    public OtpInvalidException(string message, int attemptsRemaining = 0)
        : base(message)
    {
        AttemptsRemaining = attemptsRemaining;
    }
}

public class FileValidationException : FortressException
{
    public string FileName { get; }

    public FileValidationException(string message, string fileName = "")
        : base(message)
    {
        FileName = fileName;
    }
}

public class AuditChainTamperedException : FortressException
{
    public long TamperedLogId { get; }

    public AuditChainTamperedException(string message, long tamperedLogId = 0)
        : base(message)
    {
        TamperedLogId = tamperedLogId;
    }
}
