using Fortress.Core.Enums;
using Fortress.Core.Exceptions;
using Fortress.Core.Helpers;
using Fortress.Core.Interfaces;
using Fortress.Core.Models.Domain;
using Fortress.Core.Models.Domain.Users;
using Fortress.Services.AccessControl;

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
        int maxViews = 1)
    {
        if (creator == null) throw new ArgumentNullException(nameof(creator));

        var file = _fileRepository.GetById(fileId);
        if (file == null || file.Status != FileStatus.Active)
        {
            throw new FileNotFoundException("File not found or inactive.");
        }

        // 1. Authorization check
        var ctx = new VaultAccessContext { VaultId = file.VaultId, RequestedAction = "SHARE" };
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

        // 3. Cryptographic token generation
        string rawToken = CryptoHelper.GenerateSharingToken();
        byte[] tokenHash = CryptoHelper.ComputeSha256(rawToken);

        var link = new ShareLink
        {
            FileId = fileId,
            TokenHash = tokenHash,
            CreatedBy = creator.UserId,
            CreatedAt = DateTime.UtcNow,
            ExpiresAt = DateTime.UtcNow.AddMinutes(Math.Max(1, durationMinutes)),
            MaxViews = Math.Max(1, maxViews),
            ViewsUsed = 0,
            IsRevoked = false
        };

        int linkId = _shareRepository.CreateShareLink(link);
        link.LinkId = linkId;

        _auditLogger.Log(creator.UserId, "SHARE_LINK_CREATED", $"FileId:{fileId}|LinkId:{linkId}", AuditResult.Allowed);
        return (rawToken, link);
    }

    /// <summary>
    /// Consumes a view on a temporary share link atomically and returns the associated file metadata.
    /// </summary>
    public VaultFile AccessSharedFile(string rawToken)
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

        // Atomic check-and-increment to prevent race condition view exhaustion
        bool viewAcquired = _shareRepository.IncrementViewsUsed(link.LinkId);
        if (!viewAcquired)
        {
            throw new FortressException("Maximum view limit reached for this share link.");
        }

        var file = _fileRepository.GetById(link.FileId);
        if (file == null || file.Status != FileStatus.Active)
        {
            throw new FileNotFoundException("The shared document is no longer accessible.");
        }

        _auditLogger.Log(null, "SHARE_LINK_VIEWED", $"LinkId:{link.LinkId}|FileId:{link.FileId}", AuditResult.Allowed, "AnonymousGuest");
        return file;
    }

    public void RevokeLink(User user, int linkId)
    {
        _shareRepository.RevokeLink(linkId);
        _auditLogger.Log(user.UserId, "SHARE_LINK_REVOKED", $"LinkId:{linkId}", AuditResult.Allowed);
    }
}
