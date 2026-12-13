using Fortress.Modules.Module07_FileManagement;
using Fortress.Modules.Module06_VaultManagement;
using Fortress.Shared.Contracts;
using Fortress.Shared.Database;
using Fortress.Shared.Models;
using Fortress.Modules.Module01_UserRoleManagement;
using Fortress.Shared.Enums;
using Fortress.Shared.Exceptions;
using Fortress.Shared.Utilities;
using Fortress.Core.Interfaces;
using Fortress.Core.Models.Domain;
using Fortress.Modules.Module05_AccessControl;

namespace Fortress.Services.Sharing;

public class ShareService
{
    private readonly IShareRepository _shareRepository;
    private readonly IFileRepository _fileRepository;
    private readonly IAccessGuard _accessGuard;
    private readonly IAuditLogger _auditLogger;
    private readonly IOtpService _otpService;

    public ShareService(
        IShareRepository shareRepository,
        IFileRepository fileRepository,
        IAccessGuard accessGuard,
        IAuditLogger auditLogger,
        IOtpService otpService)
    {
        _shareRepository = shareRepository ?? throw new ArgumentNullException(nameof(shareRepository));
        _fileRepository = fileRepository ?? throw new ArgumentNullException(nameof(fileRepository));
        _accessGuard = accessGuard ?? throw new ArgumentNullException(nameof(accessGuard));
        _auditLogger = auditLogger ?? throw new ArgumentNullException(nameof(auditLogger));
        _otpService = otpService ?? throw new ArgumentNullException(nameof(otpService));
    }

    /// <summary>
    /// Generates a temporary sharing link.
    /// External sharing requires fresh OTP verification. Plaintext token is returned once; hash is stored.
    /// </summary>
    public (string RawToken, ShareLink Link) CreateShareLink(
        User creator,
        int fileId,
        string? stepUpOtp = null,
        int durationMinutes = 10,
        int maxViews = 1,
        bool allowDownload = true,
        bool requiresOtp = true,
        UserSession? activeSession = null)
    {
        if (creator == null) throw new ArgumentNullException(nameof(creator));

        var file = _fileRepository.GetById(fileId);
        if (file == null || file.Status != FileStatus.Active)
        {
            throw new FileNotFoundException("File not found or inactive.");
        }

        // 1. Authorization check (supports active 10-min TopSecret grant for this vault)
        bool topSecretOk = activeSession != null && activeSession.HasValidTopSecretStepUp(file.VaultId);
        var ctx = new VaultAccessContext { VaultId = file.VaultId, RequestedAction = "SHARE", IsOtpVerifiedForTopSecret = topSecretOk };
        if (!_accessGuard.Check(creator, "FILE_SHARE", $"FileId:{fileId}", ctx))
        {
            throw new AccessDeniedException("You do not have permission to share this file.", "FILE_SHARE", $"FileId:{fileId}");
        }

        // 2. Sensitive Action Step-up OTP Verification
        if (string.IsNullOrWhiteSpace(stepUpOtp))
        {
            throw new AccessDeniedException("Generating external sharing links requires OTP verification.", "FILE_SHARE", $"FileId:{fileId}");
        }

        _otpService.VerifyOtp(creator.UserId, OtpPurpose.SENSITIVE_ACTION, stepUpOtp);

        // 3. Validate bounds & generate cryptographic token
        if (durationMinutes <= 0 || durationMinutes > 60 * 24 * 30)
            throw new ArgumentException("DurationMinutes must be between 1 minute and 30 days.", nameof(durationMinutes));
        if (maxViews <= 0 || maxViews > 1000)
            throw new ArgumentException("MaxViews must be between 1 and 1000.", nameof(maxViews));

        string rawToken = CryptoHelper.GenerateSharingToken();
        byte[] tokenHash = CryptoHelper.ComputeSha256(rawToken);

        var link = new ShareLink
        {
            FileId = fileId,
            TokenHash = tokenHash,
            CreatedBy = creator.UserId,
            CreatedAt = DateTime.UtcNow,
            ExpiresAt = DateTime.UtcNow.AddMinutes(durationMinutes),
            MaxViews = maxViews,
            ViewsUsed = 0,
            AllowDownload = allowDownload,
            RequiresOtp = requiresOtp,
            IsRevoked = false
        };

        int linkId = _shareRepository.CreateShareLink(link);
        link.LinkId = linkId;

        _auditLogger.Log(creator.UserId, "SHARE_LINK_CREATED", $"FileId:{fileId}|LinkId:{linkId}", AuditResult.Allowed);
        return (rawToken, link);
    }

    public IReadOnlyList<ShareLink> GetLinksForUser(User actor)
    {
        var all = _shareRepository.GetAllLinks();
        if (actor.IsSystemAccount || actor.RoleId == (int)UserRole.VaultManager)
            return all;
        return all.Where(l => l.CreatedBy == actor.UserId).ToList();
    }

    /// <summary>
    /// Validates a temporary share token and optionally consumes a view atomically.
    /// </summary>
    public (ShareLink Link, VaultFile File) ResolveSharedFile(string rawToken, bool consumeView = true)
    {
        if (string.IsNullOrWhiteSpace(rawToken))
            throw new FortressException("Invalid share token.");

        byte[] tokenHash = CryptoHelper.ComputeSha256(rawToken.Trim());
        var link = _shareRepository.GetByTokenHash(tokenHash);

        if (link == null)
            throw new FortressException("Share link not found.");

        if (link.IsRevoked)
            throw new FortressException("This share link has been revoked by the owner.");

        if (link.ExpiresAt <= DateTime.UtcNow)
            throw new FortressException("This share link has expired.");

        if (link.ViewsUsed >= link.MaxViews)
            throw new FortressException("Maximum view limit reached for this share link.");

        if (consumeView)
        {
            bool viewAcquired = _shareRepository.IncrementViewsUsed(link.LinkId);
            if (!viewAcquired)
                throw new FortressException("Maximum view limit reached for this share link.");
            link.ViewsUsed += 1;
            _auditLogger.Log(null, "SHARE_LINK_VIEWED", $"LinkId:{link.LinkId}|FileId:{link.FileId}", AuditResult.Allowed, "SharedAccessPortal");
        }

        var file = _fileRepository.GetById(link.FileId);
        if (file == null || file.Status != FileStatus.Active)
            throw new FileNotFoundException("The shared document is no longer accessible.");

        return (link, file);
    }

    public VaultFile AccessSharedFile(string rawToken)
    {
        var (_, file) = ResolveSharedFile(rawToken, consumeView: true);
        return file;
    }

    public void RevokeLink(User user, int linkId)
    {
        var link = _shareRepository.GetById(linkId) ?? throw new FortressException("Share link not found.");
        if (!user.IsSystemAccount && user.RoleId != (int)UserRole.VaultManager && link.CreatedBy != user.UserId)
        {
            _auditLogger.Log(user.UserId, "SHARE_LINK_REVOKED", $"LinkId:{linkId}", AuditResult.Denied, "Not link owner");
            throw new AccessDeniedException("Only the link creator, Vault Manager, or Super User can revoke this share link.", "FILE_SHARE", $"LinkId:{linkId}");
        }

        _shareRepository.RevokeLink(linkId);
        bool isOverride = user.IsSystemAccount && link.CreatedBy != user.UserId;
        _auditLogger.Log(user.UserId, "SHARE_LINK_REVOKED", $"LinkId:{linkId}", AuditResult.Allowed, null, isOverride);
    }
}
