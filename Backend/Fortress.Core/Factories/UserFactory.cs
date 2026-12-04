using Fortress.Core.Enums;
using Fortress.Core.Models.Domain.Users;

namespace Fortress.Core.Factories;

/// <summary>
/// Factory Pattern Implementation.
/// Encapsulates the instantiation logic of polymorphic User subclasses based on SQL RoleId.
/// </summary>
public static class UserFactory
{
    public static User CreateUser(
        int roleId,
        int userId,
        string fullName,
        string email,
        string emailNormalized,
        byte[] passwordHash,
        byte[] salt,
        AccountStatus status,
        int threatScore,
        bool isSystemAccount,
        DateTime? expiryDate,
        DateTime createdAt,
        DateTime? updatedAt,
        DateTime? lastLoginAt,
        byte failedLoginAttempts = 0,
        DateTime? lockoutExpiresAt = null,
        string? lockoutReason = null,
        DateTime? lockedAt = null)
    {
        User user = (UserRole)roleId switch
        {
            UserRole.SuperUser => new SuperUser(),
            UserRole.SecurityAdmin => new SecurityAdmin(),
            UserRole.VaultManager => new VaultManager(),
            UserRole.Member => new Member(),
            UserRole.Guest => new Guest(),
            UserRole.Auditor => new Auditor(),
            _ => throw new ArgumentOutOfRangeException(nameof(roleId), $"Unknown or unsupported RoleId: {roleId}")
        };

        user.UserId = userId;
        user.FullName = fullName;
        user.Email = email;
        user.EmailNormalized = emailNormalized;
        user.PasswordHash = passwordHash;
        user.Salt = salt;
        user.RoleId = roleId;
        user.Status = status;
        user.ThreatScore = threatScore;
        user.FailedLoginAttempts = failedLoginAttempts;
        user.LockoutExpiresAt = lockoutExpiresAt;
        user.LockoutReason = lockoutReason;
        user.LockedAt = lockedAt;
        user.IsSystemAccount = isSystemAccount;
        user.ExpiryDate = expiryDate;
        user.CreatedAt = createdAt;
        user.UpdatedAt = updatedAt;
        user.LastLoginAt = lastLoginAt;

        return user;
    }
}
