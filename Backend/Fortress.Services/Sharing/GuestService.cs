using System.Net;
using Fortress.Modules.Module07_FileManagement;
using Fortress.Modules.Module06_VaultManagement;
using Fortress.Shared.Contracts;
using Fortress.Shared.Database;
using Fortress.Shared.Models;
using Fortress.Modules.Module01_UserRoleManagement;
using Fortress.Shared.Constants;
using Fortress.Shared.Enums;
using Fortress.Shared.Exceptions;
using Fortress.Shared.Utilities;
using Fortress.Core.Interfaces;
using Fortress.Core.Models.Domain;
using Fortress.Services.Email;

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
        string safeGuestEmail = EmailSecurityHelper.ValidateAndNormalizeEmail(guestEmail, nameof(guestEmail));

        var (rawToken, link) = _shareService.CreateShareLink(
            actor, fileId, stepUpOtp, durationMinutes, maxViews, allowDownload: true, requiresOtp: true, activeSession);

        var inv = new GuestInvitation
        {
            LinkId = link.LinkId,
            GuestEmail = safeGuestEmail,
            Status = "Pending",
            InvitedAt = DateTime.UtcNow
        };
        inv.InvitationId = _invitationRepository.Insert(inv);

        string subject = EmailSecurityHelper.SanitizeHeaderValue($"Fortress Guest Invitation (Token expires {link.ExpiresAt:u})");
        int notifId = _notificationRepository.Insert(new EmailNotification
        {
            UserId = actor.UserId,
            Email = inv.GuestEmail,
            NotificationType = "GUEST_INVITE",
            Subject = subject,
            Status = "Pending"
        });

        string safeActor = WebUtility.HtmlEncode(actor.FullName);
        string safeToken = WebUtility.HtmlEncode(rawToken);
        string htmlBody = $"<p>You have been invited by <strong>{safeActor}</strong> to access a Fortress document.</p><p>Share token: <code>{safeToken}</code></p>";
        string idempotencyKey = $"guest-invite:{inv.InvitationId}";

        EmailSendResult sendResult;
        try
        {
            if (_emailSender is IRichEmailSender richSender)
            {
                sendResult = await richSender.SendEmailWithResultAsync(
                    inv.GuestEmail, subject, htmlBody, isHtml: true, idempotencyKey: idempotencyKey);
            }
            else
            {
                await _emailSender.SendEmailAsync(
                    inv.GuestEmail,
                    subject,
                    $"You have been invited by {actor.FullName} to access a Fortress document. Use share token: {rawToken}");
                sendResult = new EmailSendResult(true);
            }
        }
        catch (Exception ex)
        {
            sendResult = new EmailSendResult(false, null, EmailSecurityHelper.TruncateError(ex.Message));
        }

        _notificationRepository.UpdateStatus(
            notifId,
            sendResult.Succeeded ? "Sent" : "Failed",
            sendResult.Succeeded ? DateTime.UtcNow : null,
            sendResult.ErrorMessage);

        if (!sendResult.Succeeded)
        {
            _auditLogger.Log(actor.UserId, "EMAIL_DELIVERY_FAILED", $"GUEST_INVITE|{inv.GuestEmail}|{sendResult.ErrorMessage}", AuditResult.Denied);
        }

        _auditLogger.Log(actor.UserId, "GUEST_INVITED", $"{inv.GuestEmail}|LinkId:{link.LinkId}", AuditResult.Allowed);
        return (inv, link, rawToken);
    }

    public (User GuestUser, string SessionToken, UserSession Session) AcceptInvitation(
        string rawToken,
        string fullName,
        string password,
        string? deviceName = null)
    {
        if (string.IsNullOrWhiteSpace(fullName))
            throw new ArgumentException("Full name is required.", nameof(fullName));
        if (string.IsNullOrWhiteSpace(password) || password.Length < SecurityDefaults.MinimumPasswordLength)
            throw new ArgumentException($"Password must be at least {SecurityDefaults.MinimumPasswordLength} characters long.", nameof(password));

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
        {
            _auditLogger.Log(actor.UserId, "GUEST_INVITE_REVOKED", $"InvitationId:{invitationId}", AuditResult.Denied, "Not invitation owner");
            throw new AccessDeniedException("Permission denied to revoke invitation.", "FILE_SHARE", $"InvitationId:{invitationId}");
        }

        _invitationRepository.Revoke(invitationId);
        if (link != null) _shareRepository.RevokeLink(link.LinkId);
        bool isOverride = actor.IsSystemAccount && link != null && link.CreatedBy != actor.UserId;
        _auditLogger.Log(actor.UserId, "GUEST_INVITE_REVOKED", $"InvitationId:{invitationId}", AuditResult.Allowed, null, isOverride);
    }
}
