using Fortress.Core.Enums;
using Fortress.Core.Exceptions;
using Fortress.Core.Interfaces;
using Fortress.Core.Models.Domain;
using Fortress.Core.Models.Domain.Users;

namespace Fortress.Services.AccessControl;

/// <summary>
/// Centralized AccessGuard implementing the strict 9-stage authorization pipeline.
/// Guarantees that every access decision is audited and no screen/service can bypass policy.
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

    public bool Check(User user, string permissionCode, string? resource = null, object? context = null)
    {
        if (user == null)
        {
            _auditLogger.Log(null, permissionCode, resource, AuditResult.Denied, "Unauthenticated access attempt");
            return false;
        }

        // 1. Account Status Check
        if (user.Status is AccountStatus.PendingVerification or AccountStatus.Frozen or AccountStatus.Disabled)
        {
            _auditLogger.Log(user.UserId, permissionCode, resource, AuditResult.Denied, $"Account in {user.Status} status");
            return false;
        }

        // 2. Account Lock Status Check
        if (user.IsLocked())
        {
            _auditLogger.Log(user.UserId, permissionCode, resource, AuditResult.Denied, "Account locked due to threat violations");
            throw new AccountLockedException($"Account is locked. Operation '{permissionCode}' denied.", user.UserId, user.ThreatScore);
        }

        // 3. Guest Expiry Check
        if (user is Guest && user.IsExpired())
        {
            _auditLogger.Log(user.UserId, permissionCode, resource, AuditResult.Denied, "Guest account access window expired");
            return false;
        }

        // 4. Role Permission Check (RBAC)
        var userPermissions = _userRepository.GetUserPermissions(user.UserId);
        bool hasRolePermission = user.IsSystemAccount || userPermissions.Contains(permissionCode, StringComparer.OrdinalIgnoreCase);

        if (!hasRolePermission)
        {
            _threatEngine.RecordEvent(user.UserId, "ACCESS_DENIED", $"Missing role permission {permissionCode}");
            _auditLogger.Log(user.UserId, permissionCode, resource, AuditResult.Denied, "Role lacks permission");
            return false;
        }

        // 5. Resource-Specific Check (VaultAccess)
        if (context is VaultAccessContext vac)
        {
            var vault = _vaultRepository.GetById(vac.VaultId);
            if (vault == null || !vault.IsActive)
            {
                _auditLogger.Log(user.UserId, permissionCode, resource, AuditResult.Denied, "Vault inactive or not found");
                return false;
            }

            // Vault owner has full access by default
            if (vault.OwnerId != user.UserId && !user.IsSystemAccount)
            {
                var access = _vaultRepository.GetAccess(vac.VaultId, user.UserId);
                if (access == null || (access.ExpiresAt.HasValue && access.ExpiresAt.Value <= DateTime.UtcNow))
                {
                    _threatEngine.RecordEvent(user.UserId, "ACCESS_DENIED", $"No active access grant for Vault {vac.VaultId}");
                    _auditLogger.Log(user.UserId, permissionCode, resource, AuditResult.Denied, "No active VaultAccess grant found");
                    return false;
                }

                bool permitted = vac.RequestedAction switch
                {
                    "VIEW" => access.CanView,
                    "DOWNLOAD" => access.CanDownload,
                    "UPLOAD" => access.CanUpload,
                    "SHARE" => access.CanShare,
                    _ => false
                };

                if (!permitted)
                {
                    _threatEngine.RecordEvent(user.UserId, "ACCESS_DENIED", $"Action {vac.RequestedAction} not granted in Vault {vac.VaultId}");
                    _auditLogger.Log(user.UserId, permissionCode, resource, AuditResult.Denied, $"Insufficient grant for {vac.RequestedAction}");
                    return false;
                }
            }

            // 6. Vault Classification Requirements (Top Secret requires fresh step-up OTP)
            if (vault.Classification == VaultClassification.TopSecret && !vac.IsOtpVerifiedForTopSecret && !user.IsSystemAccount)
            {
                _auditLogger.Log(user.UserId, permissionCode, resource, AuditResult.Denied, "Top Secret vault requires fresh OTP verification");
                throw new AccessDeniedException("Top Secret vault access requires fresh OTP verification.", permissionCode, resource);
            }
        }

        // 7. Share-Link Expiry and Usage Restrictions
        if (context is ShareLink link)
        {
            if (!link.IsValid())
            {
                _threatEngine.RecordEvent(user.UserId, "EXPIRED_SHARE", $"Attempted access on exhausted or expired link {link.LinkId}");
                _auditLogger.Log(user.UserId, permissionCode, resource, AuditResult.Denied, "Share link expired or exhausted");
                return false;
            }
        }

        // 8. Contextual Security Restrictions (threat score check)
        if (user.ThreatScore >= 70 && !user.IsSystemAccount)
        {
            _auditLogger.Log(user.UserId, permissionCode, resource, AuditResult.Denied, "Blocked by critical threat score");
            return false;
        }

        // All 9 checks passed
        _auditLogger.Log(user.UserId, permissionCode, resource, AuditResult.Allowed, null, user.IsSystemAccount);
        return true;
    }
}

public class VaultAccessContext
{
    public int VaultId { get; set; }
    public string RequestedAction { get; set; } = "VIEW"; // VIEW, DOWNLOAD, UPLOAD, SHARE
    public bool IsOtpVerifiedForTopSecret { get; set; }
}
