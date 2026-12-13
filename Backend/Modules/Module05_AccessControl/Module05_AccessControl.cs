using Fortress.Modules.Module01_UserRoleManagement;
using Fortress.Modules.Module06_VaultManagement;
using Fortress.Shared.Constants;
using Fortress.Shared.Contracts;
using Fortress.Shared.Enums;
using Fortress.Shared.Exceptions;

namespace Fortress.Modules.Module05_AccessControl;

/// <summary>
/// Context passed into AccessGuard when authorizing vault-scoped operations.
/// </summary>
public class VaultAccessContext
{
    public int VaultId { get; set; }
    public string RequestedAction { get; set; } = "VIEW"; // VIEW, DOWNLOAD, UPLOAD, SHARE
    public bool IsOtpVerifiedForTopSecret { get; set; }
}

/// <summary>
/// Module 05: Centralized AccessGuard implementing the 9-stage authorization pipeline.
/// Evaluates identity status, lock state, expiry, RBAC role permissions, per-vault ACLs,
/// TopSecret step-up OTP, share-link validity, and threat score before auditing every decision.
/// </summary>
public class AccessGuard : IAccessGuard
{
    private readonly IUserRepository _userRepository;
    private readonly IVaultRepository _vaultRepository;
    private readonly IAuditLogger _auditLogger;
    private readonly IThreatEngine _threatEngine;

    public AccessGuard(
        IUserRepository userRepository,
        IVaultRepository vaultRepository,
        IAuditLogger auditLogger,
        IThreatEngine threatEngine)
    {
        _userRepository = userRepository ?? throw new ArgumentNullException(nameof(userRepository));
        _vaultRepository = vaultRepository ?? throw new ArgumentNullException(nameof(vaultRepository));
        _auditLogger = auditLogger ?? throw new ArgumentNullException(nameof(auditLogger));
        _threatEngine = threatEngine ?? throw new ArgumentNullException(nameof(threatEngine));
    }

    public bool Check(IUserPrincipal user, string permissionCode, string? resource = null, object? context = null)
    {
        // Stage 1: Authenticated user presence
        if (user == null)
        {
            _auditLogger.Log(null, permissionCode, resource, AuditResult.Denied, "Unauthenticated access attempt");
            return false;
        }

        // Stage 2: Account status check
        if (user.Status is AccountStatus.PendingVerification or AccountStatus.Frozen or AccountStatus.Disabled)
            return Deny(user.UserId, permissionCode, resource, $"Account in {user.Status} status");

        // Stage 3: Threat lock check
        if (user.IsLocked())
        {
            _auditLogger.Log(user.UserId, permissionCode, resource, AuditResult.Denied, "Account locked due to threat violations");
            throw new AccountLockedException($"Account is locked. Operation '{permissionCode}' denied.", user.UserId, user.ThreatScore);
        }

        // Stage 4: Guest account expiry check
        if (user.RoleId == (int)UserRole.Guest && user.IsExpired())
            return Deny(user.UserId, permissionCode, resource, "Guest account access window expired");

        bool usedOverride = false;

        // Stage 5: Role-Based Access Control (RBAC) check
        var userPermissions = _userRepository.GetUserPermissions(user.UserId);
        bool hasRolePermission = userPermissions.Contains(permissionCode, StringComparer.OrdinalIgnoreCase);
        if (!hasRolePermission)
        {
            if (user.IsSystemAccount)
            {
                usedOverride = true;
            }
            else
            {
                _threatEngine.RecordEvent(user.UserId, "ACCESS_DENIED", $"Missing role permission {permissionCode}");
                return Deny(user.UserId, permissionCode, resource, "Role lacks permission");
            }
        }

        // Stage 6 & 7: Per-vault ACL + TopSecret step-up check
        if (context is VaultAccessContext vac)
        {
            if (!CheckVaultContext(user, permissionCode, resource, vac, out bool vaultOverride))
                return false;
            if (vaultOverride)
                usedOverride = true;
        }

        // Stage 8: Share-link expiry and view-limit check
        if (context is IShareLinkCheck link && !link.IsValid())
        {
            _threatEngine.RecordEvent(user.UserId, "EXPIRED_SHARE", $"Attempted access on exhausted or expired link {link.LinkId}");
            return Deny(user.UserId, permissionCode, resource, "Share link expired or exhausted");
        }

        // Stage 9: Critical threat score block
        if (user.ThreatScore >= SecurityDefaults.CriticalThreatLimit)
        {
            if (user.IsSystemAccount)
                usedOverride = true;
            else
                return Deny(user.UserId, permissionCode, resource, "Blocked by critical threat score");
        }

        _auditLogger.Log(user.UserId, permissionCode, resource, AuditResult.Allowed, null, usedOverride);
        return true;
    }

    private bool CheckVaultContext(IUserPrincipal user, string permissionCode, string? resource, VaultAccessContext vac, out bool usedOverride)
    {
        usedOverride = false;
        var vault = _vaultRepository.GetById(vac.VaultId);
        if (vault == null || !vault.IsActive)
            return Deny(user.UserId, permissionCode, resource, "Vault inactive or not found");

        if (vault.OwnerId != user.UserId)
        {
            var access = _vaultRepository.GetAccess(vac.VaultId, user.UserId);
            bool hasValidGrant = access != null && (!access.ExpiresAt.HasValue || access.ExpiresAt.Value > DateTime.UtcNow);
            bool permitted = hasValidGrant && vac.RequestedAction switch
            {
                "VIEW" => access!.CanView,
                "DOWNLOAD" => access!.CanDownload,
                "UPLOAD" => access!.CanUpload,
                "SHARE" => access!.CanShare,
                _ => false
            };

            if (!hasValidGrant)
            {
                if (user.IsSystemAccount)
                {
                    usedOverride = true;
                }
                else
                {
                    _threatEngine.RecordEvent(user.UserId, "ACCESS_DENIED", $"No active access grant for Vault {vac.VaultId}");
                    return Deny(user.UserId, permissionCode, resource, "No active VaultAccess grant found");
                }
            }
            else if (!permitted)
            {
                if (user.IsSystemAccount)
                {
                    usedOverride = true;
                }
                else
                {
                    _threatEngine.RecordEvent(user.UserId, "ACCESS_DENIED", $"Action {vac.RequestedAction} not granted in Vault {vac.VaultId}");
                    return Deny(user.UserId, permissionCode, resource, $"Insufficient grant for {vac.RequestedAction}");
                }
            }
        }

        if (vault.Classification == VaultClassification.TopSecret && !vac.IsOtpVerifiedForTopSecret)
        {
            if (user.IsSystemAccount)
            {
                usedOverride = true;
            }
            else
            {
                _auditLogger.Log(user.UserId, permissionCode, resource, AuditResult.Denied, "Top Secret vault requires fresh OTP verification");
                throw new AccessDeniedException("Top Secret vault access requires fresh OTP verification.", permissionCode, resource);
            }
        }

        return true;
    }

    private bool Deny(int userId, string permissionCode, string? resource, string reason)
    {
        _auditLogger.Log(userId, permissionCode, resource, AuditResult.Denied, reason);
        return false;
    }
}
