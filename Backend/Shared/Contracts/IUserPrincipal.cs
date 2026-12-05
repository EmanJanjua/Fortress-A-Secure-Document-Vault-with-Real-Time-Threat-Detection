using Fortress.Shared.Enums;

namespace Fortress.Shared.Contracts;

/// <summary>
/// Cross-module identity contract implemented by the domain User entity so Shared contracts remain decoupled from Module01.
/// </summary>
public interface IUserPrincipal
{
    int UserId { get; }
    string FullName { get; }
    string Email { get; }
    int RoleId { get; }
    AccountStatus Status { get; }
    DateTime? ExpiryDate { get; }
    int ThreatScore { get; }
    bool IsSystemAccount { get; }
    bool IsLocked();
    bool IsExpired();
}
