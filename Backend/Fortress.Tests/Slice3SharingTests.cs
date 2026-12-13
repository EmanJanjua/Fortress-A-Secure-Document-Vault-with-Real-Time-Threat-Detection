using Fortress.Modules.Module07_FileManagement;
using Fortress.Modules.Module06_VaultManagement;
using Fortress.Shared.Contracts;
using Fortress.Shared.Database;
using Fortress.Shared.Models;
using Fortress.Modules.Module01_UserRoleManagement;
using Fortress.Shared.Enums;
using Fortress.Shared.Exceptions;
using Fortress.Core.Interfaces;
using Fortress.Core.Models.Domain;
using Fortress.Modules.Module05_AccessControl;
using Fortress.Services.Audit;
using Fortress.Services.Sharing;
using Fortress.Services.Threat;
using Xunit;

namespace Fortress.Tests;

public class Slice3SharingTests
{
    [Fact]
    public async Task ShareAndGuestFlow_CreatesLink_AcceptsScopedGuest_AndEnforcesMaxViews()
    {
        var userRepo = new InMemUserRepo();
        var vaultRepo = new InMemVaultRepo();
        var fileRepo = new InMemFileRepo();
        var shareRepo = new InMemShareRepo();
        var invRepo = new InMemInvRepo();
        var sessRepo = new InMemSessRepo();
        var notifRepo = new InMemNotifRepo();
        var audit = new AuditLogger(new InMemAuditRepo());
        var threat = new ThreatEngine(new InMemThreatRepo(), userRepo, new NoOpMail(), audit);
        var guard = new AccessGuard(userRepo, vaultRepo, audit, threat);
        var shareSvc = new ShareService(shareRepo, fileRepo, guard, audit, new OkOtp());
        var guestSvc = new GuestService(invRepo, shareRepo, shareSvc, userRepo, vaultRepo, fileRepo, sessRepo, notifRepo, new NoOpMail(), audit);

        var manager = userRepo.GetById(3)!;
        var (inv, link, rawToken) = await guestSvc.InviteGuestAsync(manager, 1, "guest.partner@org.local", 60, 1, "654321");

        Assert.Equal("Pending", inv.Status);
        Assert.NotEmpty(rawToken);
        Assert.Single(notifRepo.Items);

        var (guestUser, sessToken, sess) = guestSvc.AcceptInvitation(rawToken, "External Partner", "GuestPass@2026!");
        Assert.Equal((int)UserRole.Guest, guestUser.RoleId);
        Assert.NotEmpty(sessToken);
        Assert.Equal("Accepted", invRepo.GetById(inv.InvitationId)!.Status);

        var grant = vaultRepo.GetAccess(1, guestUser.UserId);
        Assert.NotNull(grant);
        Assert.True(grant!.CanView);
        Assert.False(grant.CanUpload);
        Assert.False(grant.CanShare);
        Assert.True(sess.IsActive());

        // Consume single allowed view -> succeeds once, fails second time
        var (_, file) = shareSvc.ResolveSharedFile(rawToken, consumeView: true);
        Assert.Equal(1, file.FileId);
        Assert.Throws<FortressException>(() => shareSvc.ResolveSharedFile(rawToken, consumeView: true));
    }

    private sealed class OkOtp : IOtpService
    {
        public Task<string> GenerateAndSendOtpAsync(IUserPrincipal user, OtpPurpose purpose, string? destinationEmail = null) => Task.FromResult("654321");
        public bool VerifyOtp(int userId, OtpPurpose purpose, string rawOtpCode) => true;
        public bool CanResendOtp(int userId, OtpPurpose purpose) => true;
    }

    private sealed class InMemShareRepo : IShareRepository
    {
        private readonly List<ShareLink> _links = new();
        public int CreateShareLink(ShareLink link) { link.LinkId = _links.Count + 1; _links.Add(link); return link.LinkId; }
        public ShareLink? GetById(int linkId) => _links.FirstOrDefault(l => l.LinkId == linkId);
        public ShareLink? GetByTokenHash(byte[] tokenHash) => _links.FirstOrDefault(l => l.TokenHash.SequenceEqual(tokenHash));
        public bool IncrementViewsUsed(int linkId)
        {
            var l = GetById(linkId);
            if (l == null || l.IsRevoked || l.ExpiresAt <= DateTime.UtcNow || l.ViewsUsed >= l.MaxViews) return false;
            l.ViewsUsed++;
            return true;
        }
        public void RevokeLink(int linkId) { var l = GetById(linkId); if (l != null) l.IsRevoked = true; }
        public IReadOnlyList<ShareLink> GetActiveLinks() => _links.Where(l => l.IsValid()).ToList();
        public IReadOnlyList<ShareLink> GetAllLinks() => _links;
    }

    private sealed class InMemInvRepo : IGuestInvitationRepository
    {
        private readonly List<GuestInvitation> _list = new();
        public int Insert(GuestInvitation inv) { inv.InvitationId = _list.Count + 1; _list.Add(inv); return inv.InvitationId; }
        public GuestInvitation? GetById(int id) => _list.FirstOrDefault(i => i.InvitationId == id);
        public GuestInvitation? GetPendingByLinkId(int linkId) => _list.FirstOrDefault(i => i.LinkId == linkId && i.Status == "Pending");
        public IReadOnlyList<GuestInvitation> GetAll() => _list;
        public void MarkAccepted(int id, int guestUserId) { var i = GetById(id); if (i != null) { i.Status = "Accepted"; i.GuestUserId = guestUserId; i.AcceptedAt = DateTime.UtcNow; } }
        public void Revoke(int id) { var i = GetById(id); if (i != null) i.Status = "Revoked"; }
    }

    private sealed class InMemUserRepo : IUserRepository
    {
        private readonly List<User> _users = new() { new VaultManager { UserId = 3, FullName = "Mgr", Email = "m@f.local", EmailNormalized = "M@F.LOCAL", RoleId = 3, Status = AccountStatus.Active } };
        public User? GetById(int userId) => _users.FirstOrDefault(u => u.UserId == userId);
        public User? GetByEmail(string email) => _users.FirstOrDefault(u => u.EmailNormalized == email.Trim().ToUpperInvariant());
        public int Insert(User user) { user.UserId = _users.Count + 10; _users.Add(user); return user.UserId; }
        public void Update(User user) { }
        public void UpdatePassword(int userId, byte[] passwordHash, byte[] salt) { }
        public void UpdateStatus(int userId, string status) { }
        public void LockUser(int userId, string? reason) { }
        public void UpdateFailedLoginState(int userId, byte failedAttempts, DateTime? lockoutExpiresAt) { }
        public void UpdateLastLogin(int userId) { }
        public void UpdateThreatScore(int userId, int threatScore) { }
        public void RecordLoginAttempt(int? userId, string email, bool success, string? deviceName, string? ipAddress) { }
        public IReadOnlyList<User> GetAll() => _users;
        public IReadOnlyList<string> GetUserPermissions(int userId) => new[] { "FILE_VIEW", "FILE_DOWNLOAD", "FILE_SHARE" };
    }

    private sealed class InMemVaultRepo : IVaultRepository
    {
        private readonly Vault _v = new() { VaultId = 1, Name = "Normal", Classification = VaultClassification.Normal, OwnerId = 3, IsActive = true };
        private readonly List<VaultAccess> _acls = new();
        public Vault? GetById(int vaultId) => vaultId == 1 ? _v : null;
        public IReadOnlyList<Vault> GetAllVaults() => new[] { _v };
        public IReadOnlyList<Vault> GetVaultsByOwner(int ownerId) => new[] { _v };
        public IReadOnlyList<Vault> GetAccessibleVaults(int userId) => new[] { _v };
        public int CreateVault(Vault vault) => 1;
        public void UpdateVault(Vault vault) { }
        public VaultAccess? GetAccess(int vaultId, int userId) => _acls.FirstOrDefault(a => a.VaultId == vaultId && a.UserId == userId);
        public IReadOnlyList<VaultAccess> GetAccessList(int vaultId) => _acls;
        public void SetAccess(VaultAccess access) { _acls.RemoveAll(a => a.VaultId == access.VaultId && a.UserId == access.UserId); _acls.Add(access); }
        public void RemoveAccess(int vaultId, int userId) => _acls.RemoveAll(a => a.VaultId == vaultId && a.UserId == userId);
    }

    private sealed class InMemFileRepo : IFileRepository
    {
        private readonly VaultFile _f = new() { FileId = 1, VaultId = 1, FileName = "doc.pdf", Status = FileStatus.Active };
        public VaultFile? GetById(int fileId) => fileId == 1 ? _f : null;
        public IReadOnlyList<VaultFile> GetFilesByVault(int vaultId) => new[] { _f };
        public int InsertFile(VaultFile file) => 1;
        public void UpdateFileName(int fileId, string newFileName) { }
        public void UpdateFileStatus(int fileId, string status) { }
        public void UpdateFileAfterNewVersion(int fileId, string storedFileName, string storedPath, long sizeBytes, byte[] fileHash) { }
        public void InsertVersion(FileVersion version) { }
        public IReadOnlyList<FileVersion> GetVersions(int fileId) => Array.Empty<FileVersion>();
    }

    private sealed class InMemSessRepo : IUserSessionRepository
    {
        public readonly List<UserSession> List = new();
        public Guid CreateSession(UserSession session) { List.Add(session); return session.SessionId; }
        public UserSession? GetByTokenHash(byte[] tokenHash) => List.FirstOrDefault();
        public IReadOnlyList<UserSession> GetByUserId(int userId) => List;
        public void TouchLastActivity(Guid sessionId) { }
        public void GrantTopSecretAccess(Guid sessionId, int vaultId, DateTime expiresAt) { }
        public void RevokeSession(Guid sessionId) { }
        public void RevokeAllForUser(int userId) { }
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

    private sealed class InMemThreatRepo : IThreatRepository
    {
        public void InsertEvent(ThreatEvent threatEvent) { }
        public ThreatRule? GetRule(string eventType) => new() { EventType = eventType, Points = 5, IsEnabled = true };
        public IReadOnlyList<ThreatRule> GetAllRules() => Array.Empty<ThreatRule>();
        public IReadOnlyList<ThreatEvent> GetRecentAllEvents(int count = 100) => Array.Empty<ThreatEvent>();
        public IReadOnlyList<ThreatEvent> GetRecentEvents(int userId, TimeSpan window) => Array.Empty<ThreatEvent>();
        public int GetUserRecentEventCount(int userId, string eventType, TimeSpan window) => 0;
        public void UpdateRule(string eventType, int points, bool isEnabled) { }
    }

    private sealed class NoOpMail : IEmailSender
    {
        public Task SendEmailAsync(string toEmail, string subject, string body, bool isHtml = false) => Task.CompletedTask;
        public Task SendOtpEmailAsync(string toEmail, string fullName, string otpCode, string purpose) => Task.CompletedTask;
        public Task SendSecurityAlertAsync(string toEmail, string adminName, string targetUserEmail, string alertReason, int threatScore) => Task.CompletedTask;
    }
}
