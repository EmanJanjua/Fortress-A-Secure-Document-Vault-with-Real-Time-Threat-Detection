using Fortress.Core.Enums;
using Fortress.Core.Exceptions;
using Fortress.Core.Interfaces;
using Fortress.Core.Models.Domain;
using Fortress.Core.Models.Domain.Users;
using Fortress.Services.AccessControl;

namespace Fortress.Services.Vaults;

public class VaultService
{
    private readonly IVaultRepository _vaultRepository;
    private readonly IFileRepository _fileRepository;
    private readonly IAccessGuard _accessGuard;
    private readonly IAuditLogger _auditLogger;
    private readonly IOtpService _otpService;

    public VaultService(
        IVaultRepository vaultRepository,
        IFileRepository fileRepository,
        IAccessGuard accessGuard,
        IAuditLogger auditLogger,
        IOtpService otpService)
    {
        _vaultRepository = vaultRepository ?? throw new ArgumentNullException(nameof(vaultRepository));
        _fileRepository = fileRepository ?? throw new ArgumentNullException(nameof(fileRepository));
        _accessGuard = accessGuard ?? throw new ArgumentNullException(nameof(accessGuard));
        _auditLogger = auditLogger ?? throw new ArgumentNullException(nameof(auditLogger));
        _otpService = otpService ?? throw new ArgumentNullException(nameof(otpService));
    }

    public Vault CreateVault(User user, string name, string description, VaultClassification classification)
    {
        if (user == null) throw new ArgumentNullException(nameof(user));
        if (string.IsNullOrWhiteSpace(name)) throw new ArgumentException("Vault name cannot be empty.", nameof(name));

        if (!_accessGuard.Check(user, "VAULT_CREATE", name))
        {
            throw new AccessDeniedException("You do not have permission to create vaults.", "VAULT_CREATE", name);
        }

        var vault = new Vault
        {
            Name = name.Trim(),
            Description = description.Trim(),
            Classification = classification,
            OwnerId = user.UserId,
            IsActive = true,
            CreatedAt = DateTime.UtcNow
        };

        int vaultId = _vaultRepository.CreateVault(vault);
        vault.VaultId = vaultId;

        _auditLogger.Log(user.UserId, "VAULT_CREATE", $"VaultId:{vaultId}|Name:{name}", AuditResult.Allowed);
        return vault;
    }

    public IReadOnlyList<Vault> GetAccessibleVaults(User user)
    {
        if (user == null) throw new ArgumentNullException(nameof(user));

        if (user.IsSystemAccount)
        {
            return _vaultRepository.GetAllVaults();
        }

        return _vaultRepository.GetAccessibleVaults(user.UserId);
    }

    public Vault GetVaultById(User user, int vaultId)
    {
        if (user == null) throw new ArgumentNullException(nameof(user));
        var vault = _vaultRepository.GetById(vaultId) ?? throw new FortressException("Vault not found.");
        if (!user.IsSystemAccount && vault.OwnerId != user.UserId)
        {
            var access = _vaultRepository.GetAccess(vaultId, user.UserId);
            if (access == null || !access.CanView || (access.ExpiresAt.HasValue && access.ExpiresAt.Value <= DateTime.UtcNow))
                throw new AccessDeniedException("You do not have view access to this vault.", "VAULT_VIEW", $"VaultId:{vaultId}");
        }
        return vault;
    }

    public Vault UpdateVault(User user, int vaultId, string name, string description, VaultClassification classification, bool isActive)
    {
        if (user == null) throw new ArgumentNullException(nameof(user));
        if (string.IsNullOrWhiteSpace(name)) throw new ArgumentException("Vault name cannot be empty.", nameof(name));

        var vault = _vaultRepository.GetById(vaultId) ?? throw new FortressException("Vault not found.");
        if (vault.OwnerId != user.UserId && !user.IsSystemAccount)
            throw new AccessDeniedException("Only the vault owner or Super User can update vault settings.", "VAULT_UPDATE", $"VaultId:{vaultId}");

        if (!_accessGuard.Check(user, "VAULT_UPDATE", $"VaultId:{vaultId}"))
            throw new AccessDeniedException("Permission denied to update vault.", "VAULT_UPDATE", $"VaultId:{vaultId}");

        vault.Name = name.Trim();
        vault.Description = description.Trim();
        vault.Classification = classification;
        vault.IsActive = isActive;
        vault.UpdatedAt = DateTime.UtcNow;

        _vaultRepository.UpdateVault(vault);
        _auditLogger.Log(user.UserId, "VAULT_UPDATE", $"VaultId:{vaultId}|Classification:{classification}", AuditResult.Allowed);
        return vault;
    }

    public IReadOnlyList<VaultFile> GetVaultFiles(User user, int vaultId, string? stepUpOtp = null, UserSession? activeSession = null)
    {
        if (user == null) throw new ArgumentNullException(nameof(user));

        var vault = _vaultRepository.GetById(vaultId);
        if (vault == null || !vault.IsActive)
        {
            throw new FortressException("Vault not found or is inactive.");
        }

        bool isOtpVerified = activeSession != null && activeSession.HasValidTopSecretStepUp(vaultId);
        if (vault.Classification == VaultClassification.TopSecret && !user.IsSystemAccount && !isOtpVerified)
        {
            if (string.IsNullOrWhiteSpace(stepUpOtp))
            {
                throw new AccessDeniedException("Top Secret vaults require fresh OTP verification to view files.", "VAULT_VIEW", $"VaultId:{vaultId}");
            }
            isOtpVerified = _otpService.VerifyOtp(user.UserId, OtpPurpose.SENSITIVE_ACTION, stepUpOtp);
        }

        var ctx = new VaultAccessContext
        {
            VaultId = vaultId,
            RequestedAction = "VIEW",
            IsOtpVerifiedForTopSecret = isOtpVerified
        };

        if (!_accessGuard.Check(user, "FILE_VIEW", $"VaultId:{vaultId}", ctx))
        {
            throw new AccessDeniedException("Access denied to view files in this vault.", "FILE_VIEW", $"VaultId:{vaultId}");
        }

        return _fileRepository.GetFilesByVault(vaultId);
    }

    public IReadOnlyList<VaultAccess> GetAccessList(User actor, int vaultId)
    {
        var vault = _vaultRepository.GetById(vaultId) ?? throw new FortressException("Vault not found.");
        if (vault.OwnerId != actor.UserId && !actor.IsSystemAccount)
            throw new AccessDeniedException("Only the vault owner or Super User can inspect vault permissions.");
        return _vaultRepository.GetAccessList(vaultId);
    }

    public void GrantAccess(User owner, int vaultId, int targetUserId, bool canView, bool canDownload, bool canUpload, bool canShare, DateTime? expiresAt = null)
    {
        var vault = _vaultRepository.GetById(vaultId);
        if (vault == null) throw new FortressException("Vault not found.");

        if (vault.OwnerId != owner.UserId && !owner.IsSystemAccount)
        {
            throw new AccessDeniedException("Only the vault owner or Super User can assign vault permissions.");
        }

        var access = new VaultAccess
        {
            VaultId = vaultId,
            UserId = targetUserId,
            CanView = canView,
            CanDownload = canDownload,
            CanUpload = canUpload,
            CanShare = canShare,
            GrantedAt = DateTime.UtcNow,
            GrantedBy = owner.UserId,
            ExpiresAt = expiresAt
        };

        _vaultRepository.SetAccess(access);
        _auditLogger.Log(owner.UserId, "VAULT_PERMISSION_GRANT", $"Vault:{vaultId}|TargetUser:{targetUserId}", AuditResult.Allowed);
    }

    public void RevokeAccess(User owner, int vaultId, int targetUserId)
    {
        var vault = _vaultRepository.GetById(vaultId);
        if (vault == null) throw new FortressException("Vault not found.");

        if (vault.OwnerId != owner.UserId && !owner.IsSystemAccount)
        {
            throw new AccessDeniedException("Only the vault owner or Super User can revoke vault permissions.");
        }

        _vaultRepository.RemoveAccess(vaultId, targetUserId);
        _auditLogger.Log(owner.UserId, "VAULT_PERMISSION_REVOKE", $"Vault:{vaultId}|TargetUser:{targetUserId}", AuditResult.Allowed);
    }
}
