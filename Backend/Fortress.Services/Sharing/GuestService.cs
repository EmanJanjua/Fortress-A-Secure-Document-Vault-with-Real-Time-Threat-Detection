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

namespace Fortress.Services.Sharing;

/// <summary>
/// Manages external guest invitations, automatic scoped Guest provisioning, and invitation revocation.
/// </summary>
public class GuestService
{
    private readonly IGuestInvitationRepository _invitationRepository;
    private readonly IShareRepository _shareRepository;
    private readonly ShareService _shareService;
    private readonly IUserRepository _userRepository;
    private readonly IVaultRepository _vaultRepository;
    private readonly IFileRepository _fileRepository;
    private readonly IUserSessionRepository _sessionRepository;
    private readonly INotificationRepository _notificationRepository;
    private readonly IEmailSender _emailSender;
    private readonly IAuditLogger _auditLogger;

    public GuestService(
        IGuestInvitationRepository invitationRepository,
        IShareRepository shareRepository,
        ShareService shareService,
        IUserRepository userRepository,
        IVaultRepository vaultRepository,
        IFileRepository fileRepository,
        IUserSessionRepository sessionRepository,
        INotificationRepository notificationRepository,
        IEmailSender emailSender,
        IAuditLogger auditLogger)
    {
        _invitationRepository = invitationRepository;
        _shareRepository = shareRepository;
        _shareService = shareService;
        _userRepository = userRepository;
        _vaultRepository = vaultRepository;
        _fileRepository = fileRepository;
        _sessionRepository = sessionRepository;
        _notificationRepository = notificationRepository;
        _emailSender = emailSender;
        _auditLogger = auditLogger;
    }

    public IReadOnlyList<GuestInvitation> GetInvitationsForActor(User actor)
    {
        var all = _invitationRepository.GetAll();
        if (actor.IsSystemAccount || actor.RoleId == (int)UserRole.VaultManager)
            return all;

        var myLinks = _shareRepository.GetAllLinks().Where(l => l.CreatedBy == actor.UserId).Select(l => l.LinkId).ToHashSet();
        return all.Where(i => myLinks.Contains(i.LinkId)).ToList();
    }

    public async Task<(GuestInvitation Invitation, ShareLink Link, string RawToken)> InviteGuestAsync(
        User actor,
        int fileId,
        string guestEmail,
        int durationMinutes,
        int maxViews,
        string? stepUpOtp,
        UserSession? activeSession = null)
    {
        if (string.IsNullOrWhiteSpace(guestEmail) || !guestEmail.Contains('@'))
            throw new ArgumentException("A valid guest email address is required.", nameof(guestEmail));

        var (rawToken, link) = _shareService.CreateShareLink(
            actor, fileId, stepUpOtp, durationMinutes, maxViews, allowDownload: true, requiresOtp: true, activeSession);

        var inv = new GuestInvitation
        {
            LinkId = link.LinkId,
            GuestEmail = guestEmail.Trim(),
            Status = "Pending",
            InvitedAt = DateTime.UtcNow
        };
        inv.InvitationId = _invitationRepository.Insert(inv);

        string subject = $"Fortress Guest Invitation (Token expires {link.ExpiresAt:u})";
        _notificationRepository.Insert(new EmailNotification
        {
            UserId = actor.UserId,
            Email = inv.GuestEmail,
            NotificationType = "GUEST_INVITE",
            Subject = subject,
            Status = "Sent",
            SentAt = DateTime.UtcNow
        });

        await _emailSender.SendEmailAsync(
            inv.GuestEmail,
            subject,
            $"You have been invited by {actor.FullName} to access a Fortress document. Use share token: {rawToken}");

        _auditLogger.Log(actor.UserId, "GUEST_INVITED", $"{inv.GuestEmail}|LinkId:{link.LinkId}", AuditResult.Allowed);
        return (inv, link, rawToken);
    }

    public (User GuestUser, string SessionToken, UserSession Session) AcceptInvitation(
        string rawToken,
        string fullName,
        string password,
        string? deviceName = null)
    {
        if (string.IsNullOrWhiteSpace(fullName) || string.IsNullOrWhiteSpace(password) || password.Length < 8)
            throw new ArgumentException("FullName and Password (>= 8 characters) are required.");

        var (link, file) = _shareService.ResolveSharedFile(rawToken, consumeView: false);
        var pending = _invitationRepository.GetPendingByLinkId(link.LinkId)
            ?? throw new FortressException("No pending guest invitation found for this token.");

        string normalized = pending.GuestEmail.Trim().ToUpperInvariant();
        var existingUser = _userRepository.GetByEmail(normalized);

        User guestUser;
        if (existingUser == null)
        {
            byte[] salt = CryptoHelper.GenerateSalt(32);
            byte[] hash = CryptoHelper.HashPassword(password, salt);
            guestUser = UserFactory.CreateUser(
                (int)UserRole.Guest, 0, fullName.Trim(), pending.GuestEmail.Trim(), normalized,
                hash, salt, AccountStatus.Active, 0, false, link.ExpiresAt, DateTime.UtcNow, null, DateTime.UtcNow);
            guestUser.UserId = _userRepository.Insert(guestUser);
        }
        else
        {
            if (existingUser.IsLocked())
                throw new AccountLockedException("Guest account is locked.", existingUser.UserId, existingUser.ThreatScore);
            guestUser = existingUser;
        }

        // Grant read-only scoped VaultAccess bound to ShareLink expiry
        _vaultRepository.SetAccess(new VaultAccess
        {
            VaultId = file.VaultId,
            UserId = guestUser.UserId,
            CanView = true,
            CanDownload = link.AllowDownload,
            CanUpload = false,
            CanShare = false,
            GrantedAt = DateTime.UtcNow,
            GrantedBy = link.CreatedBy,
            ExpiresAt = link.ExpiresAt
        });

        _invitationRepository.MarkAccepted(pending.InvitationId, guestUser.UserId);

        string sessionToken = CryptoHelper.GenerateSharingToken();
        var session = new UserSession
        {
            SessionId = Guid.NewGuid(),
            UserId = guestUser.UserId,
            SessionTokenHash = CryptoHelper.ComputeSha256(sessionToken),
            DeviceName = string.IsNullOrWhiteSpace(deviceName) ? "GuestBrowser" : deviceName.Trim(),
            CreatedAt = DateTime.UtcNow,
            ExpiresAt = link.ExpiresAt,
            LastActivityAt = DateTime.UtcNow,
            IsRevoked = false
        };
        _sessionRepository.CreateSession(session);
        _auditLogger.Log(guestUser.UserId, "GUEST_INVITE_ACCEPTED", pending.GuestEmail, AuditResult.Allowed, session.DeviceName);

        return (guestUser, sessionToken, session);
    }

    public void RevokeInvitation(User actor, int invitationId)
    {
        var inv = _invitationRepository.GetById(invitationId) ?? throw new FortressException("Invitation not found.");
        var link = _shareRepository.GetById(inv.LinkId);
        if (!actor.IsSystemAccount && actor.RoleId != (int)UserRole.VaultManager && link?.CreatedBy != actor.UserId)
            throw new AccessDeniedException("Permission denied to revoke invitation.", "FILE_SHARE", $"InvitationId:{invitationId}");

        _invitationRepository.Revoke(invitationId);
        if (link != null) _shareRepository.RevokeLink(link.LinkId);
        _auditLogger.Log(actor.UserId, "GUEST_INVITE_REVOKED", $"InvitationId:{invitationId}", AuditResult.Allowed);
    }
}
