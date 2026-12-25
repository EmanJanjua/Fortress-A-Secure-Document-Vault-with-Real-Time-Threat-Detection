using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Fortress.Api.Controllers;
using Fortress.Api.DTOs;
using Fortress.Core.Interfaces;
using Fortress.Core.Models.Domain;
using Fortress.Modules.Module01_UserRoleManagement;
using Fortress.Services.Audit;
using Fortress.Services.Authentication;
using Fortress.Services.Email;
using Fortress.Services.Otp;
using Fortress.Services.Threat;
using Fortress.Shared.Constants;
using Fortress.Shared.Contracts;
using Fortress.Shared.Enums;
using Fortress.Shared.Exceptions;
using Fortress.Shared.Models;
using Fortress.Shared.Utilities;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Xunit;

namespace Fortress.Tests;

public class EmailAndOtpSecurityTests
{
    [Fact]
    public async Task SmtpEmailSender_ValidatesEmail_SanitizesHeaders_AndRespectsFallbackSetting()
    {
        // Unconfigured SMTP with fallback disabled returns structured failure
        var strictSender = new SmtpEmailSender("smtp.gmail.com", 587, true, "", "", allowDevFallback: false);
        var failResult = await strictSender.SendOtpEmailWithResultAsync("user@company.com", "Ali", "123456", "LOGIN");
        Assert.False(failResult.Succeeded);
        Assert.Contains("not configured", failResult.ErrorMessage ?? "", StringComparison.OrdinalIgnoreCase);

        // Unconfigured SMTP in Development with fallback enabled returns dev fallback success
        var devSender = new SmtpEmailSender("smtp.gmail.com", 587, true, "", "", allowDevFallback: true);
        var devResult = await devSender.SendOtpEmailWithResultAsync("user@company.com", "Ali", "123456", "LOGIN");
        Assert.True(devResult.Succeeded);

        // Rejects invalid email and header newline injection
        await Assert.ThrowsAsync<ArgumentException>(() => strictSender.SendEmailWithResultAsync("invalid-email", "Hi", "Body"));
        await Assert.ThrowsAsync<ArgumentException>(() => strictSender.SendEmailWithResultAsync("u@a.com\r\nBcc:evil@a.com", "Hi", "Body"));

        // SanitizeHeaderValue strips CRLF and BuildOtpHtml escapes HTML script tags without hidden spam-trigger styles
        Assert.Equal("Line1Injected", EmailSecurityHelper.SanitizeHeaderValue("Line1\r\nInjected"));
        string html = EmailSecurityHelper.BuildOtpHtml("<script>alert(1)</script>", "654321", "LOGIN");
        Assert.DoesNotContain("<script>", html);
        Assert.Contains("&lt;script&gt;alert(1)&lt;/script&gt;", html);
        Assert.DoesNotContain("display:none", html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("opacity:0", html, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task OtpService_InvalidatesPriorOtps_EnforcesAtomicVerify_AccountStatus_AndNotifications()
    {
        var otpRepo = new MemOtpRepo();
        var notifRepo = new MemNotifRepo();
        var settingsRepo = new MemSettingsRepo();
        settingsRepo.UpsertSetting("OTP_RESEND_COOLDOWN", "1", "1s cooldown for test");
        settingsRepo.UpsertSetting("OTP_MAX_ATTEMPTS", "3", "3 attempts");
        settingsRepo.UpsertSetting("OTP_EXPIRY_MINUTES", "5", "5 min");

        var sender = new RecordingRichEmailSender { NextResult = new EmailSendResult(true, "id_1") };
        var svc = new OtpService(otpRepo, sender, settingsRepo, notifRepo);

        var activeMember = new Member { UserId = 4, FullName = "Zainab", Email = "zainab@company.com", Status = AccountStatus.Active };

        // Generate 1st OTP
        string otp1 = await svc.GenerateAndSendOtpAsync(activeMember, OtpPurpose.LOGIN);
        Assert.Single(notifRepo.Items);
        Assert.Equal("Sent", notifRepo.Items[0].Status);

        // Simulate cooldown elapsed so resend succeeds
        otpRepo.Records[0].LastSentAt = DateTime.UtcNow.AddSeconds(-5);
        string otp2 = await svc.GenerateAndSendOtpAsync(activeMember, OtpPurpose.LOGIN);
        Assert.True(otpRepo.Records[0].IsUsed); // Prior unused OTP invalidated!
        Assert.False(otpRepo.Records[1].IsUsed);
        Assert.Equal(1, otpRepo.Records[1].ResendCount);

        // Old OTP1 no longer works
        Assert.Throws<OtpInvalidException>(() => svc.VerifyOtp(activeMember.UserId, OtpPurpose.LOGIN, otp1));

        // New OTP2 succeeds once, and second verification fails atomically
        Assert.True(svc.VerifyOtp(activeMember.UserId, OtpPurpose.LOGIN, otp2));
        Assert.Throws<OtpInvalidException>(() => svc.VerifyOtp(activeMember.UserId, OtpPurpose.LOGIN, otp2));

        // Locked / Frozen / Expired users are blocked
        var locked = new Member { UserId = 5, FullName = "L", Email = "l@company.com", Status = AccountStatus.Locked };
        await Assert.ThrowsAsync<AccountLockedException>(() => svc.GenerateAndSendOtpAsync(locked, OtpPurpose.LOGIN));

        var expired = new Guest { UserId = 6, FullName = "G", Email = "g@company.com", Status = AccountStatus.Active, ExpiryDate = DateTime.UtcNow.AddMinutes(-1) };
        await Assert.ThrowsAsync<AccessDeniedException>(() => svc.GenerateAndSendOtpAsync(expired, OtpPurpose.LOGIN));

        // Email failure marks EmailNotifications as Failed, invalidates the undelivered OTP, and throws FortressException
        sender.NextResult = new EmailSendResult(false, null, "Provider error");
        var pendingUser = new Member { UserId = 7, FullName = "P", Email = "p@company.com", Status = AccountStatus.PendingVerification };
        await Assert.ThrowsAsync<FortressException>(() => svc.GenerateAndSendOtpAsync(pendingUser, OtpPurpose.REGISTER));
        Assert.Equal("Failed", notifRepo.Items.Last().Status);
        Assert.Equal("Provider error", notifRepo.Items.Last().ErrorMessage);
        Assert.True(otpRepo.Records.Last().IsUsed);
    }

    [Fact]
    public async Task AuthController_SendOtp_EnforcesAuthForSensitive_ChallengeForLogin_AndNoEnumeration()
    {
        var userRepo = new MemUserRepo();
        var otpRepo = new MemOtpRepo();
        var otpSvc = new OtpService(otpRepo, new RecordingRichEmailSender { NextResult = new EmailSendResult(true, "id_1") });
        var audit = new AuditLogger(new MemAuditRepo());
        var threat = new ThreatEngine(new MemThreatRepo(), userRepo, new RecordingRichEmailSender(), audit);
        var authSvc = new AuthenticationService(userRepo, otpSvc, threat, audit);
        var challengeTokens = new OtpChallengeTokenService();

        var controller = new AuthController(authSvc, userRepo, otpSvc, new MemSessRepo(), audit, challengeTokens)
        {
            ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext() }
        };

        // 1. SENSITIVE_ACTION without session -> 401
        var unauthSens = await controller.SendOtp(new SendOtpRequest("SENSITIVE_ACTION", 1, null));
        Assert.IsType<UnauthorizedObjectResult>(unauthSens);

        // 2. SENSITIVE_ACTION with authenticated user ignores req.UserId=1 and targets currentUser (UserId=4)
        controller.HttpContext.Items[SecurityDefaults.CurrentUserItemKey] = userRepo.GetById(4)!;
        var authSens = await controller.SendOtp(new SendOtpRequest("SENSITIVE_ACTION", 1, null));
        Assert.IsType<OkObjectResult>(authSens);
        Assert.All(otpRepo.Records, r => Assert.Equal(4, r.UserId));

        // 3. LOGIN resend without challenge token -> 401
        controller.HttpContext.Items.Clear();
        var noChallenge = await controller.SendOtp(new SendOtpRequest("LOGIN", 4, null, null));
        Assert.IsType<UnauthorizedObjectResult>(noChallenge);

        // 4. LOGIN resend with mismatched challenge token -> 401
        string tokenForUser1 = challengeTokens.IssueToken(1, OtpPurpose.LOGIN);
        var wrongChallenge = await controller.SendOtp(new SendOtpRequest("LOGIN", 4, null, tokenForUser1));
        Assert.IsType<UnauthorizedObjectResult>(wrongChallenge);

        // 5. LOGIN resend with valid challenge token for User 4 -> 200 OK
        string tokenForUser4 = challengeTokens.IssueToken(4, OtpPurpose.LOGIN);
        var okChallenge = await controller.SendOtp(new SendOtpRequest("LOGIN", 4, null, tokenForUser4));
        Assert.IsType<OkObjectResult>(okChallenge);

        // 6. REGISTER for non-existent user returns generic 200 OK (no 404 enumeration)
        var nonExistentReg = await controller.SendOtp(new SendOtpRequest("REGISTER", 9999, "nobody@company.com"));
        Assert.IsType<OkObjectResult>(nonExistentReg);

        // 7. PendingVerification user can re-register to get a fresh OTP instead of hitting a deadlock
        var pendingUser = await authSvc.RegisterAsync("Pending User", "pending@company.com", "StrongPass@2026!");
        Assert.Equal(AccountStatus.PendingVerification, pendingUser.Status);
        otpRepo.Records.Last().LastSentAt = DateTime.UtcNow.AddSeconds(-120);
        var reRegistered = await authSvc.RegisterAsync("Pending User Updated", "pending@company.com", "StrongPass2@2026!");
        Assert.Equal(pendingUser.UserId, reRegistered.UserId);
        Assert.Equal("Pending User Updated", reRegistered.FullName);
    }

    // ---- Test Doubles ----

    private sealed class RecordingRichEmailSender : IRichEmailSender
    {
        public EmailSendResult NextResult { get; set; } = new(true, "msg_1");
        public Task SendEmailAsync(string toEmail, string subject, string body, bool isHtml = false) => Task.CompletedTask;
        public Task SendOtpEmailAsync(string toEmail, string fullName, string otpCode, string purpose) => Task.CompletedTask;
        public Task SendSecurityAlertAsync(string toEmail, string adminName, string targetUserEmail, string alertReason, int threatScore) => Task.CompletedTask;
        public Task<EmailSendResult> SendEmailWithResultAsync(string toEmail, string subject, string body, bool isHtml = false, string? idempotencyKey = null, CancellationToken cancellationToken = default) => Task.FromResult(NextResult);
        public Task<EmailSendResult> SendOtpEmailWithResultAsync(string toEmail, string fullName, string otpCode, string purpose, string? idempotencyKey = null, CancellationToken cancellationToken = default) => Task.FromResult(NextResult);
        public Task<EmailSendResult> SendSecurityAlertWithResultAsync(string toEmail, string adminName, string targetUserEmail, string alertReason, int threatScore, string? idempotencyKey = null, CancellationToken cancellationToken = default) => Task.FromResult(NextResult);
    }

    private sealed class MemOtpRepo : IOtpRepository
    {
        public readonly List<OtpCode> Records = new();
        public int SaveOtp(OtpCode otp)
        {
            foreach (var r in Records.Where(r => r.UserId == otp.UserId && r.Purpose == otp.Purpose && !r.IsUsed))
                r.IsUsed = true;
            otp.OtpId = Records.Count + 1;
            Records.Add(otp);
            return otp.OtpId;
        }
        public OtpCode? GetActiveOtp(int userId, string purpose) =>
            Records.Where(r => r.UserId == userId && r.Purpose.ToString() == purpose && !r.IsUsed)
                   .OrderByDescending(r => r.OtpId).FirstOrDefault();
        public bool TryMarkOtpUsed(int otpId, int maxAttempts = 3)
        {
            var r = Records.FirstOrDefault(x => x.OtpId == otpId && !x.IsUsed && x.Attempts < maxAttempts && x.ExpiresAt > DateTime.UtcNow);
            if (r == null) return false;
            r.IsUsed = true;
            return true;
        }
        public void MarkOtpUsed(int otpId) { var r = Records.FirstOrDefault(x => x.OtpId == otpId); if (r != null) r.IsUsed = true; }
        public void IncrementAttempts(int otpId) { var r = Records.FirstOrDefault(x => x.OtpId == otpId && !x.IsUsed && x.Attempts < 3); if (r != null) r.Attempts++; }
        public int GetRecentResendCount(int userId, string purpose, TimeSpan window) =>
            Records.Count(r => r.UserId == userId && r.Purpose.ToString() == purpose && r.CreatedAt >= DateTime.UtcNow - window);
    }

    private sealed class MemNotifRepo : INotificationRepository
    {
        public readonly List<EmailNotification> Items = new();
        public int Insert(EmailNotification n) { n.NotificationId = Items.Count + 1; Items.Add(n); return n.NotificationId; }
        public void UpdateStatus(int notificationId, string status, DateTime? sentAt = null, string? errorMessage = null)
        {
            var n = Items.FirstOrDefault(x => x.NotificationId == notificationId);
            if (n != null) { n.Status = status; n.SentAt = sentAt; n.ErrorMessage = errorMessage; }
        }
        public IReadOnlyList<EmailNotification> GetAllRecent(int count = 100) => Items;
        public IReadOnlyList<EmailNotification> GetByUserId(int userId, int count = 100) => Items.Where(i => i.UserId == userId).ToList();
    }

    private sealed class MemSettingsRepo : ISystemSettingRepository
    {
        private readonly Dictionary<string, SystemSetting> _map = new(StringComparer.OrdinalIgnoreCase);
        public IReadOnlyList<SystemSetting> GetAll() => _map.Values.ToList();
        public SystemSetting? GetByKey(string key) => _map.GetValueOrDefault(key);
        public void UpsertSetting(string key, string value, string? description = null) =>
            _map[key] = new SystemSetting { SettingKey = key, SettingValue = value, Description = description };
    }

    private sealed class MemUserRepo : IUserRepository
    {
        private readonly Dictionary<int, User> _users = new()
        {
            [1] = new SuperUser { UserId = 1, FullName = "Admin", Email = "admin@company.com", EmailNormalized = "ADMIN@COMPANY.COM", Status = AccountStatus.Active },
            [4] = new Member { UserId = 4, FullName = "Member", Email = "mem@company.com", EmailNormalized = "MEM@COMPANY.COM", Status = AccountStatus.Active }
        };
        public User? GetById(int userId) => _users.GetValueOrDefault(userId);
        public User? GetByEmail(string email) => _users.Values.FirstOrDefault(u => u.EmailNormalized == email.Trim().ToUpperInvariant());
        public int Insert(User user) { user.UserId = _users.Keys.Max() + 1; _users[user.UserId] = user; return user.UserId; }
        public void Update(User user) { }
        public void UpdatePassword(int userId, byte[] passwordHash, byte[] salt) { }
        public void UpdateStatus(int userId, string status) { }
        public void LockUser(int userId, string? reason) { }
        public void UpdateFailedLoginState(int userId, byte failedAttempts, DateTime? lockoutExpiresAt) { }
        public void UpdateLastLogin(int userId) { }
        public void UpdateThreatScore(int userId, int threatScore) { }
        public void RecordLoginAttempt(int? userId, string email, bool success, string? deviceName, string? ipAddress) { }
        public IReadOnlyList<User> GetAll() => _users.Values.ToList();
        public IReadOnlyList<string> GetUserPermissions(int userId) => new[] { "FILE_VIEW" };
    }

    private sealed class MemSessRepo : IUserSessionRepository
    {
        public Guid CreateSession(UserSession session) => session.SessionId;
        public UserSession? GetByTokenHash(byte[] tokenHash) => null;
        public IReadOnlyList<UserSession> GetByUserId(int userId) => Array.Empty<UserSession>();
        public void TouchLastActivity(Guid sessionId) { }
        public void GrantTopSecretAccess(Guid sessionId, int vaultId, DateTime expiresAt) { }
        public void RevokeSession(Guid sessionId) { }
        public void RevokeAllForUser(int userId) { }
    }

    private sealed class MemThreatRepo : IThreatRepository
    {
        public void InsertEvent(ThreatEvent threatEvent) { }
        public ThreatRule? GetRule(string eventType) => new() { EventType = eventType, Points = 5, IsEnabled = true };
        public IReadOnlyList<ThreatRule> GetAllRules() => Array.Empty<ThreatRule>();
        public IReadOnlyList<ThreatEvent> GetRecentAllEvents(int count = 100) => Array.Empty<ThreatEvent>();
        public IReadOnlyList<ThreatEvent> GetRecentEvents(int userId, TimeSpan window) => Array.Empty<ThreatEvent>();
        public int GetUserRecentEventCount(int userId, string eventType, TimeSpan window) => 0;
        public void UpdateRule(string eventType, int points, bool isEnabled) { }
    }

    private sealed class MemAuditRepo : IAuditRepository
    {
        private readonly List<AuditEntry> _e = new();
        public long InsertAuditLog(AuditEntry entry) { entry.LogId = _e.Count + 1; _e.Add(entry); return entry.LogId; }
        public AuditEntry? GetLatestEntry() => _e.LastOrDefault();
        public IReadOnlyList<AuditEntry> GetAllChronological() => _e;
        public IReadOnlyList<AuditEntry> GetRecent(int count) => _e;
    }
}
