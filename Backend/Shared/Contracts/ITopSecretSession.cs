namespace Fortress.Shared.Contracts;

/// <summary>
/// Cross-module contract for checking and updating 10-minute session + vault scoped TopSecret step-up elevation.
/// </summary>
public interface ITopSecretSession
{
    Guid SessionId { get; }
    bool HasValidTopSecretStepUp(int vaultId);
    void SetTopSecretStepUp(int vaultId, DateTime expiresAt);
}

/// <summary>
/// Cross-module persistence hook allowing Module 07 to persist a TopSecret step-up grant without referencing Module 02.
/// </summary>
public interface ITopSecretSessionManager
{
    void GrantTopSecretAccess(Guid sessionId, int vaultId, DateTime expiresAt);
}
