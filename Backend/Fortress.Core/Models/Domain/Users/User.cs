using Fortress.Core.Enums;
using Fortress.Core.Models.DTOs;

namespace Fortress.Core.Models.Domain.Users;

/// <summary>
/// Abstract base class demonstrating OOP Abstraction, Encapsulation, and Inheritance.
/// Contains shared account logic and declares polymorphic contracts.
/// </summary>
public abstract class User
{
    public int UserId { get; set; }
    public string FullName { get; set; } = string.Empty;
    public string Email { get; set; } = string.Empty;
    public string EmailNormalized { get; set; } = string.Empty;
    public byte[] PasswordHash { get; set; } = Array.Empty<byte>();
    public byte[] Salt { get; set; } = Array.Empty<byte>();
    public int RoleId { get; set; }
    public AccountStatus Status { get; set; } = AccountStatus.PendingVerification;
    public DateTime? ExpiryDate { get; set; }
    public int ThreatScore { get; set; }
    public byte FailedLoginAttempts { get; set; }
    public DateTime? LockoutExpiresAt { get; set; }
    public string? LockoutReason { get; set; }
    public DateTime? LockedAt { get; set; }
    public bool IsSystemAccount { get; set; }
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
    public DateTime? UpdatedAt { get; set; }
    public DateTime? LastLoginAt { get; set; }

    /// <summary>
    /// Polymorphic contract: Each derived user class provides its own customized dashboard representation.
    /// </summary>
    public abstract DashboardViewModel GetDashboard();

    /// <summary>
    /// Polymorphic contract: Each user subclass defines its permissible navigation menu items.
    /// </summary>
    public abstract IReadOnlyList<string> GetAllowedMenus();

    /// <summary>
    /// Virtual method allowing role-specific checks for sensitive operations.
    /// </summary>
    public virtual bool CanPerformSensitiveAction(string actionCode) => false;

    public bool IsActive() => Status == AccountStatus.Active;
    public bool IsLocked() => Status == AccountStatus.Locked;
    public bool IsInCooldown() => LockoutExpiresAt.HasValue && LockoutExpiresAt.Value > DateTime.UtcNow;
    public bool IsExpired() => ExpiryDate.HasValue && ExpiryDate.Value <= DateTime.UtcNow;

    public ThreatLevel GetThreatLevel() => ThreatScore switch
    {
        >= 70 => ThreatLevel.Critical,
        >= 40 => ThreatLevel.Suspicious,
        _ => ThreatLevel.Normal
    };

    public void IncreaseThreatScore(int points)
    {
        ThreatScore = Math.Clamp(ThreatScore + points, 0, 100);
        if (ThreatScore >= 70 && !IsSystemAccount)
        {
            Status = AccountStatus.Locked;
        }
    }

    public void DecayThreatScore(int points)
    {
        ThreatScore = Math.Clamp(ThreatScore - points, 0, 100);
    }
}
