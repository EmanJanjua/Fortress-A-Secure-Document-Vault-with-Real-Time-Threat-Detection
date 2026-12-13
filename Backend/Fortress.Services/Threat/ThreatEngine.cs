using System.Net;
using Fortress.Core.Interfaces;
using Fortress.Core.Models.Domain;
using Fortress.Modules.Module01_UserRoleManagement;
using Fortress.Services.Email;
using Fortress.Shared.Constants;
using Fortress.Shared.Contracts;
using Fortress.Shared.Enums;

namespace Fortress.Services.Threat;

public class ThreatEngine : IThreatEngine
{
    private readonly IThreatRepository _threatRepository;
    private readonly IUserRepository _userRepository;
    private readonly IEmailSender _emailSender;
    private readonly IAuditLogger _auditLogger;
    private readonly IUserSessionRepository? _sessionRepository;
    private readonly INotificationRepository? _notificationRepository;

    public const int SuspiciousThreshold = 40;
    public const int CriticalThreshold = 70;

    public ThreatEngine(
        IThreatRepository threatRepository,
        IUserRepository userRepository,
        IEmailSender emailSender,
        IAuditLogger auditLogger,
        IUserSessionRepository? sessionRepository = null,
        INotificationRepository? notificationRepository = null)
    {
        _threatRepository = threatRepository ?? throw new ArgumentNullException(nameof(threatRepository));
        _userRepository = userRepository ?? throw new ArgumentNullException(nameof(userRepository));
        _emailSender = emailSender ?? throw new ArgumentNullException(nameof(emailSender));
        _auditLogger = auditLogger ?? throw new ArgumentNullException(nameof(auditLogger));
        _sessionRepository = sessionRepository;
        _notificationRepository = notificationRepository;
    }

    public void RecordEvent(int userId, string eventType, string? description = null)
    {
        var rule = _threatRepository.GetRule(eventType);
        int points = rule?.Points ?? 10;

        var threatEvent = new ThreatEvent
        {
            UserId = userId,
            EventType = eventType,
            Points = points,
            Description = description,
            CreatedAt = DateTime.UtcNow
        };

        _threatRepository.InsertEvent(threatEvent);

        var user = _userRepository.GetById(userId);
        if (user == null) return;

        int newScore = Math.Clamp(user.ThreatScore + points, 0, 100);
        _userRepository.UpdateThreatScore(userId, newScore);
        user.ThreatScore = newScore;

        _auditLogger.Log(userId, "THREAT_EVENT_RECORDED", $"{eventType} (+{points} pts) -> Total: {newScore}", AuditResult.Allowed);

        // Check if critical threshold reached -> Auto-lock, revoke active sessions, and alert Super User
        if (newScore >= SecurityDefaults.CriticalThreatLimit && !user.IsSystemAccount && !user.IsLocked())
        {
            string reason = $"ThreatScore {newScore} crossed critical threshold ({eventType})";
            _userRepository.LockUser(userId, reason);
            _sessionRepository?.RevokeAllForUser(userId);
            _auditLogger.Log(userId, "ACCOUNT_AUTO_LOCKED", $"ThreatScore: {newScore} crossed critical threshold", AuditResult.Allowed);

            // Alert Super User via email & record notification
            NotifySuperUserOfLockout(user, eventType, newScore);
        }
    }

    public int CalculateThreatScore(int userId)
    {
        var user = _userRepository.GetById(userId);
        return user?.ThreatScore ?? 0;
    }

    public void ApplyDecay(int userId, int points = 5)
    {
        var user = _userRepository.GetById(userId);
        if (user == null || user.ThreatScore <= 0 || user.IsLocked()) return;

        int newScore = Math.Max(0, user.ThreatScore - points);
        _userRepository.UpdateThreatScore(userId, newScore);
        _auditLogger.Log(userId, "THREAT_SCORE_DECAY", $"-{points} pts -> Total: {newScore}", AuditResult.Allowed);
    }

    public ThreatLevel GetThreatLevel(int threatScore) => threatScore switch
    {
        >= SecurityDefaults.CriticalThreatLimit => ThreatLevel.Critical,
        >= SecurityDefaults.SuspiciousThreatLimit => ThreatLevel.Suspicious,
        _ => ThreatLevel.Normal
    };

    private void NotifySuperUserOfLockout(User lockedUser, string triggeringEvent, int threatScore)
    {
        try
        {
            var allUsers = _userRepository.GetAll();
            var superUser = allUsers.FirstOrDefault(u => u.RoleId == (int)UserRole.SuperUser || u.IsSystemAccount);
            if (superUser == null) return;

            string subject = EmailSecurityHelper.SanitizeHeaderValue($"Fortress Security Alert: Account Locked ({WebUtility.HtmlEncode(lockedUser.Email)})");
            int? notifId = _notificationRepository?.Insert(new EmailNotification
            {
                UserId = superUser.UserId,
                Email = superUser.Email,
                NotificationType = "SECURITY_ALERT",
                Subject = subject,
                Status = "Pending"
            });

            string alertReason = $"Critical threat score accumulated ({threatScore}/100) triggered by event: {triggeringEvent}";
            string idempotencyKey = $"security-alert:{lockedUser.UserId}:{threatScore}:{DateTime.UtcNow:yyyyMMddHHmm}";

            EmailSendResult result;
            try
            {
                if (_emailSender is IRichEmailSender richSender)
                {
                    result = richSender
                        .SendSecurityAlertWithResultAsync(superUser.Email, superUser.FullName, lockedUser.Email, alertReason, threatScore, idempotencyKey)
                        .GetAwaiter()
                        .GetResult();
                }
                else
                {
                    _emailSender
                        .SendSecurityAlertAsync(superUser.Email, superUser.FullName, lockedUser.Email, alertReason, threatScore)
                        .GetAwaiter()
                        .GetResult();
                    result = new EmailSendResult(true);
                }
            }
            catch (Exception ex)
            {
                result = new EmailSendResult(false, null, EmailSecurityHelper.TruncateError(ex.Message));
            }

            if (notifId.HasValue)
            {
                _notificationRepository?.UpdateStatus(
                    notifId.Value,
                    result.Succeeded ? "Sent" : "Failed",
                    result.Succeeded ? DateTime.UtcNow : null,
                    result.ErrorMessage);
            }

            if (!result.Succeeded)
            {
                _auditLogger.Log(superUser.UserId, "EMAIL_DELIVERY_FAILED", $"SECURITY_ALERT|{result.ErrorMessage}", AuditResult.Denied);
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[ALERT WARNING] Could not schedule SuperUser alert email: {ex.Message}");
        }
    }
}
