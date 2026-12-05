namespace Fortress.Shared.Contracts;

public interface IAccessGuard
{
    /// <summary>
    /// Evaluates the 9-stage authorization pipeline and logs every decision to AuditLog.
    /// </summary>
    bool Check(IUserPrincipal user, string permissionCode, string? resource = null, object? context = null);
}
