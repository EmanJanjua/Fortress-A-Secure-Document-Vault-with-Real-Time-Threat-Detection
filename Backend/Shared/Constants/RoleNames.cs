using Fortress.Shared.Enums;

namespace Fortress.Shared.Constants;

/// <summary>
/// Canonical display names matching dbo.Roles.RoleName and Frontend RBAC badges.
/// </summary>
public static class RoleNames
{
    public const string SuperUser = "Super User";
    public const string SecurityAdmin = "Security Admin";
    public const string VaultManager = "Vault Manager";
    public const string Member = "Member";
    public const string Guest = "Guest";
    public const string Auditor = "Auditor";

    public static string FromRoleId(int roleId) => (UserRole)roleId switch
    {
        UserRole.SuperUser => SuperUser,
        UserRole.SecurityAdmin => SecurityAdmin,
        UserRole.VaultManager => VaultManager,
        UserRole.Member => Member,
        UserRole.Guest => Guest,
        UserRole.Auditor => Auditor,
        _ => Member
    };
}
