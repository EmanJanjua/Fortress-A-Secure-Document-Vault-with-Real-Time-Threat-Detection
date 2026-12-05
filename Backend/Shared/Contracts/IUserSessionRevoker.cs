namespace Fortress.Shared.Contracts;

/// <summary>
/// Cross-module session revocation contract so Module01/Module12 can revoke active sessions on account lock without circular dependencies.
/// </summary>
public interface IUserSessionRevoker
{
    void RevokeAllForUser(int userId);
}
