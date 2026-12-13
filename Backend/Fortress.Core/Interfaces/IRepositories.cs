using Fortress.Core.Models.Domain;

namespace Fortress.Core.Interfaces;

public interface IRepository<T> where T : class
{
    T? GetById(int id);
    IReadOnlyList<T> GetAll();
}

public interface IShareRepository
{
    int CreateShareLink(ShareLink link);
    ShareLink? GetById(int linkId);
    ShareLink? GetByTokenHash(byte[] tokenHash);
    bool IncrementViewsUsed(int linkId);
    void RevokeLink(int linkId);
    IReadOnlyList<ShareLink> GetActiveLinks();
    IReadOnlyList<ShareLink> GetAllLinks();
}

public interface IGuestInvitationRepository
{
    int Insert(GuestInvitation invitation);
    GuestInvitation? GetById(int invitationId);
    GuestInvitation? GetPendingByLinkId(int linkId);
    IReadOnlyList<GuestInvitation> GetAll();
    void MarkAccepted(int invitationId, int guestUserId);
    void Revoke(int invitationId);
}

public interface IOtpRepository
{
    int SaveOtp(OtpCode otp);
    OtpCode? GetActiveOtp(int userId, string purpose);
    bool TryMarkOtpUsed(int otpId, int maxAttempts = 3);
    void MarkOtpUsed(int otpId);
    void IncrementAttempts(int otpId);
    int GetRecentResendCount(int userId, string purpose, TimeSpan window);
}

public interface IThreatRepository
{
    void InsertEvent(ThreatEvent threatEvent);
    ThreatRule? GetRule(string eventType);
    IReadOnlyList<ThreatRule> GetAllRules();
    IReadOnlyList<ThreatEvent> GetRecentAllEvents(int count = 100);
    IReadOnlyList<ThreatEvent> GetRecentEvents(int userId, TimeSpan window);
    int GetUserRecentEventCount(int userId, string eventType, TimeSpan window);
    void UpdateRule(string eventType, int points, bool isEnabled);
}

public interface IAuditRepository
{
    long InsertAuditLog(AuditEntry entry);
    AuditEntry? GetLatestEntry();
    IReadOnlyList<AuditEntry> GetAllChronological();
    IReadOnlyList<AuditEntry> GetRecent(int count);
}

/// <summary>
/// Extends IAuditRepository with database-level atomic hash-chain insertion and full-history search.
/// </summary>
public interface IAtomicAuditRepository : IAuditRepository
{
    long InsertChainedAuditLog(Func<byte[], AuditEntry> entryFactory);
    IReadOnlyList<AuditEntry> Search(
        int? userId = null,
        int? roleId = null,
        string? action = null,
        string? result = null,
        bool? isOverride = null,
        DateTime? fromUtc = null,
        DateTime? toUtc = null,
        int limit = 1000);
}

public interface IUserSessionRepository
{
    Guid CreateSession(UserSession session);
    UserSession? GetByTokenHash(byte[] tokenHash);
    IReadOnlyList<UserSession> GetByUserId(int userId);
    void TouchLastActivity(Guid sessionId);
    void GrantTopSecretAccess(Guid sessionId, int vaultId, DateTime expiresAt);
    void RevokeSession(Guid sessionId);
    void RevokeAllForUser(int userId);
}

public interface ISystemSettingRepository
{
    IReadOnlyList<SystemSetting> GetAll();
    SystemSetting? GetByKey(string key);
    void UpsertSetting(string key, string value, string? description = null);
}

public interface INotificationRepository
{
    int Insert(EmailNotification notification);
    void UpdateStatus(int notificationId, string status, DateTime? sentAt = null, string? errorMessage = null);
    IReadOnlyList<EmailNotification> GetAllRecent(int count = 100);
    IReadOnlyList<EmailNotification> GetByUserId(int userId, int count = 100);
}
