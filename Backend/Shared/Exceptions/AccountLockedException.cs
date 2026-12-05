namespace Fortress.Shared.Exceptions;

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
