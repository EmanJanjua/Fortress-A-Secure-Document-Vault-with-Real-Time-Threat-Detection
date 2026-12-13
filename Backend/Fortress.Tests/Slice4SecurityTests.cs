using Fortress.Shared.Contracts;
using Fortress.Shared.Database;
using Fortress.Shared.Models;
using Fortress.Modules.Module01_UserRoleManagement;
using Fortress.Shared.Enums;
using Fortress.Core.Interfaces;
using Fortress.Core.Models.Domain;
using Fortress.Services.Audit;
using Fortress.Services.Threat;
using Xunit;

namespace Fortress.Tests;

public class Slice4SecurityTests
{
    [Fact]
    public void ThreatEngine_AutoLocksUserAndRevokesSessions_WhenCriticalThreshold70Reached()
    {
        var users = new InMemUserRepo();
        var sess = new InMemSessRepo();
        var notif = new InMemNotifRepo();
        var threatRepo = new InMemThreatRepo();
        var audit = new AuditLogger(new InMemAuditRepo());
        var engine = new ThreatEngine(threatRepo, users, new NoOpMail(), audit, sess, notif);

        // 25 * 3 = 75 -> crosses 70 critical limit
        engine.RecordEvent(4, "EXCESS_DOWNLOAD", "Burst 1");
        Assert.False(users.Member.IsLocked());

        engine.RecordEvent(4, "EXCESS_DOWNLOAD", "Burst 2");
        Assert.Equal(50, users.Member.ThreatScore);
        Assert.Equal(ThreatLevel.Suspicious, engine.GetThreatLevel(users.Member.ThreatScore));
        Assert.False(users.Member.IsLocked());

        engine.RecordEvent(4, "EXCESS_DOWNLOAD", "Burst 3");
        Assert.Equal(75, users.Member.ThreatScore);
        Assert.True(users.Member.IsLocked());
        Assert.True(sess.RevokedAllCalled);
        Assert.Single(notif.Items);
    }

    private sealed class InMemUserRepo : IUserRepository
    {
        public readonly SuperUser Admin = new() { UserId = 1, FullName = "SU", Email = "admin@f.local", EmailNormalized = "ADMIN@F.LOCAL", RoleId = 1, Status = AccountStatus.Active, IsSystemAccount = true };
        public readonly Member Member = new() { UserId = 4, FullName = "Mem", Email = "m@f.local", EmailNormalized = "M@F.LOCAL", RoleId = 4, Status = AccountStatus.Active, ThreatScore = 0 };
        public User? GetById(int userId) => userId == 1 ? Admin : (userId == 4 ? Member : null);
        public User? GetByEmail(string email) => Member;
        public int Insert(User user) => 4;
        public void Update(User user) { }
        public void UpdatePassword(int userId, byte[] passwordHash, byte[] salt) { }
        public void UpdateStatus(int userId, string status) { }
        public void LockUser(int userId, string? reason) { if (userId == 4) { Member.Status = AccountStatus.Locked; Member.LockoutReason = reason; } }
        public void UpdateFailedLoginState(int userId, byte failedAttempts, DateTime? lockoutExpiresAt) { }
        public void UpdateLastLogin(int userId) { }
        public void UpdateThreatScore(int userId, int threatScore) { if (userId == 4) Member.ThreatScore = threatScore; }
        public void RecordLoginAttempt(int? userId, string email, bool success, string? deviceName, string? ipAddress) { }
        public IReadOnlyList<User> GetAll() => new User[] { Admin, Member };
        public IReadOnlyList<string> GetUserPermissions(int userId) => new[] { "FILE_VIEW" };
    }

    private sealed class InMemThreatRepo : IThreatRepository
    {
        private readonly List<ThreatEvent> _events = new();
        private readonly ThreatRule _rule = new() { EventType = "EXCESS_DOWNLOAD", Points = 25, IsEnabled = true };
        public void InsertEvent(ThreatEvent e) => _events.Add(e);
        public ThreatRule? GetRule(string eventType) => _rule;
        public IReadOnlyList<ThreatRule> GetAllRules() => new[] { _rule };
        public IReadOnlyList<ThreatEvent> GetRecentAllEvents(int count = 100) => _events;
        public IReadOnlyList<ThreatEvent> GetRecentEvents(int userId, TimeSpan window) => _events;
        public int GetUserRecentEventCount(int userId, string eventType, TimeSpan window) => 0;
        public void UpdateRule(string eventType, int points, bool isEnabled) { _rule.Points = points; _rule.IsEnabled = isEnabled; }
    }

    private sealed class InMemSessRepo : IUserSessionRepository
    {
        public bool RevokedAllCalled;
        public Guid CreateSession(UserSession session) => session.SessionId;
        public UserSession? GetByTokenHash(byte[] tokenHash) => null;
        public IReadOnlyList<UserSession> GetByUserId(int userId) => Array.Empty<UserSession>();
        public void TouchLastActivity(Guid sessionId) { }
        public void GrantTopSecretAccess(Guid sessionId, int vaultId, DateTime expiresAt) { }
        public void RevokeSession(Guid sessionId) { }
        public void RevokeAllForUser(int userId) { if (userId == 4) RevokedAllCalled = true; }
    }

    private sealed class InMemNotifRepo : INotificationRepository
    {
        public readonly List<EmailNotification> Items = new();
        public int Insert(EmailNotification n) { n.NotificationId = Items.Count + 1; Items.Add(n); return n.NotificationId; }
        public void UpdateStatus(int notificationId, string status, DateTime? sentAt = null, string? errorMessage = null)
        {
            var n = Items.FirstOrDefault(x => x.NotificationId == notificationId);
            if (n != null) { n.Status = status; n.SentAt = sentAt; n.ErrorMessage = errorMessage; }
        }
        public IReadOnlyList<EmailNotification> GetAllRecent(int count = 100) => Items;
        public IReadOnlyList<EmailNotification> GetByUserId(int userId, int count = 100) => Items;
    }

    private sealed class InMemAuditRepo : IAuditRepository
    {
        private readonly List<AuditEntry> _e = new();
        public long InsertAuditLog(AuditEntry entry) { entry.LogId = _e.Count + 1; _e.Add(entry); return entry.LogId; }
        public AuditEntry? GetLatestEntry() => _e.LastOrDefault();
        public IReadOnlyList<AuditEntry> GetAllChronological() => _e;
        public IReadOnlyList<AuditEntry> GetRecent(int count) => _e;
    }

    private sealed class NoOpMail : IEmailSender
    {
        public Task SendEmailAsync(string toEmail, string subject, string body, bool isHtml = false) => Task.CompletedTask;
        public Task SendOtpEmailAsync(string toEmail, string fullName, string otpCode, string purpose) => Task.CompletedTask;
        public Task SendSecurityAlertAsync(string toEmail, string adminName, string targetUserEmail, string alertReason, int threatScore) => Task.CompletedTask;
    }
}
