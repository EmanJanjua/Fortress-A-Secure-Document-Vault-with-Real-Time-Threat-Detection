using Fortress.Core.Models.Domain;
using Fortress.Core.Models.Domain.Users;

namespace Fortress.Core.Interfaces;

public interface IRepository<T> where T : class
{
    T? GetById(int id);
    IReadOnlyList<T> GetAll();
}

public interface IUserRepository
{
    User? GetById(int userId);
    User? GetByEmail(string email);
    int Insert(User user);
    void Update(User user);
    void UpdatePassword(int userId, byte[] passwordHash, byte[] salt);
    void UpdateStatus(int userId, string status);
    void LockUser(int userId, string? reason);
    void UpdateFailedLoginState(int userId, byte failedAttempts, DateTime? lockoutExpiresAt);
    void UpdateLastLogin(int userId);
    void UpdateThreatScore(int userId, int threatScore);
    void RecordLoginAttempt(int? userId, string email, bool success, string? deviceName, string? ipAddress);
    IReadOnlyList<User> GetAll();
    IReadOnlyList<string> GetUserPermissions(int userId);
}

public interface IVaultRepository
{
    Vault? GetById(int vaultId);
    IReadOnlyList<Vault> GetAllVaults();
    IReadOnlyList<Vault> GetVaultsByOwner(int ownerId);
    IReadOnlyList<Vault> GetAccessibleVaults(int userId);
    int CreateVault(Vault vault);
    void UpdateVault(Vault vault);
    VaultAccess? GetAccess(int vaultId, int userId);
    IReadOnlyList<VaultAccess> GetAccessList(int vaultId);
    void SetAccess(VaultAccess access);
    void RemoveAccess(int vaultId, int userId);
}

public interface IFileRepository
{
    VaultFile? GetById(int fileId);
    IReadOnlyList<VaultFile> GetFilesByVault(int vaultId);
    int InsertFile(VaultFile file);
    void UpdateFileName(int fileId, string newFileName);
    void UpdateFileStatus(int fileId, string status);
    void UpdateFileAfterNewVersion(int fileId, string storedFileName, string storedPath, long sizeBytes, byte[] fileHash);
    void InsertVersion(FileVersion version);
    IReadOnlyList<FileVersion> GetVersions(int fileId);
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
    IReadOnlyList<EmailNotification> GetAllRecent(int count = 100);
    IReadOnlyList<EmailNotification> GetByUserId(int userId, int count = 100);
}

public interface IRoleRepository
{
    IReadOnlyList<RoleInfo> GetAllRoles();
    IReadOnlyList<PermissionInfo> GetAllPermissions();
    Dictionary<int, IReadOnlyList<string>> GetRolePermissionsMap();
}
