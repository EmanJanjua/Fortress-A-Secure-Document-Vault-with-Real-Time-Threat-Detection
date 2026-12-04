using Fortress.Core.Enums;

namespace Fortress.Core.Models.Domain;

public class Vault
{
    public int VaultId { get; set; }
    public string Name { get; set; } = string.Empty;
    public string Description { get; set; } = string.Empty;
    public VaultClassification Classification { get; set; } = VaultClassification.Normal;
    public int OwnerId { get; set; }
    public bool IsActive { get; set; } = true;
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
    public DateTime? UpdatedAt { get; set; }
}

public class VaultAccess
{
    public int VaultId { get; set; }
    public int UserId { get; set; }
    public bool CanView { get; set; }
    public bool CanDownload { get; set; }
    public bool CanUpload { get; set; }
    public bool CanShare { get; set; }
    public DateTime GrantedAt { get; set; } = DateTime.UtcNow;
    public int GrantedBy { get; set; }
    public DateTime? ExpiresAt { get; set; }
}

public class VaultFile
{
    public int FileId { get; set; }
    public int VaultId { get; set; }
    public string FileName { get; set; } = string.Empty;
    public string StoredFileName { get; set; } = string.Empty;
    public string StoredPath { get; set; } = string.Empty;
    public string Extension { get; set; } = string.Empty;
    public string? ContentType { get; set; }
    public long SizeBytes { get; set; }
    public int UploadedBy { get; set; }
    public DateTime UploadedAt { get; set; } = DateTime.UtcNow;
    public byte[] FileHash { get; set; } = Array.Empty<byte>();
    public FileStatus Status { get; set; } = FileStatus.Active;
}

public class FileVersion
{
    public int VersionId { get; set; }
    public int FileId { get; set; }
    public int VersionNumber { get; set; }
    public string StoredPath { get; set; } = string.Empty;
    public byte[] FileHash { get; set; } = Array.Empty<byte>();
    public long SizeBytes { get; set; }
    public int UploadedBy { get; set; }
    public DateTime UploadedAt { get; set; } = DateTime.UtcNow;
}

public class ShareLink
{
    public int LinkId { get; set; }
    public int FileId { get; set; }
    public byte[] TokenHash { get; set; } = Array.Empty<byte>();
    public int CreatedBy { get; set; }
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
    public DateTime ExpiresAt { get; set; }
    public int MaxViews { get; set; }
    public int ViewsUsed { get; set; }
    public bool AllowDownload { get; set; } = true;
    public bool RequiresOtp { get; set; } = true;
    public bool IsRevoked { get; set; }

    public bool IsValid() => !IsRevoked && ExpiresAt > DateTime.UtcNow && ViewsUsed < MaxViews;
}

public class GuestInvitation
{
    public int InvitationId { get; set; }
    public int LinkId { get; set; }
    public string GuestEmail { get; set; } = string.Empty;
    public int? GuestUserId { get; set; }
    public DateTime InvitedAt { get; set; } = DateTime.UtcNow;
    public DateTime? AcceptedAt { get; set; }
    public string Status { get; set; } = "Pending";
}

public class OtpCode
{
    public int OtpId { get; set; }
    public int UserId { get; set; }
    public byte[] CodeHash { get; set; } = Array.Empty<byte>();
    public byte[] Salt { get; set; } = Array.Empty<byte>();
    public OtpPurpose Purpose { get; set; }
    public DateTime ExpiresAt { get; set; }
    public int Attempts { get; set; }
    public int ResendCount { get; set; }
    public DateTime LastSentAt { get; set; }
    public bool IsUsed { get; set; }
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;

    public bool IsValid() => !IsUsed && ExpiresAt > DateTime.UtcNow && Attempts < 3;
}

public class LoginAttempt
{
    public int AttemptId { get; set; }
    public int? UserId { get; set; }
    public string Email { get; set; } = string.Empty;
    public bool Success { get; set; }
    public DateTime Timestamp { get; set; } = DateTime.UtcNow;
    public string? DeviceName { get; set; }
    public string? IpAddress { get; set; }
}

public class ThreatRule
{
    public string EventType { get; set; } = string.Empty;
    public int Points { get; set; }
    public bool IsEnabled { get; set; } = true;
    public string? Description { get; set; }
    public DateTime UpdatedAt { get; set; } = DateTime.UtcNow;
}

public class ThreatEvent
{
    public int EventId { get; set; }
    public int UserId { get; set; }
    public string EventType { get; set; } = string.Empty;
    public int Points { get; set; }
    public string? Description { get; set; }
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
}

public class UserSession
{
    public Guid SessionId { get; set; } = Guid.NewGuid();
    public int UserId { get; set; }
    public byte[] SessionTokenHash { get; set; } = Array.Empty<byte>();
    public string? DeviceName { get; set; }
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
    public DateTime ExpiresAt { get; set; }
    public DateTime? LastActivityAt { get; set; }
    public int? TopSecretVaultId { get; set; }
    public DateTime? TopSecretTokenExpiresAt { get; set; }
    public bool IsRevoked { get; set; }

    public bool IsActive() => !IsRevoked && ExpiresAt > DateTime.UtcNow;

    public bool HasValidTopSecretStepUp(int vaultId) =>
        IsActive()
        && TopSecretVaultId == vaultId
        && TopSecretTokenExpiresAt.HasValue
        && TopSecretTokenExpiresAt.Value > DateTime.UtcNow;
}

public class SystemSetting
{
    public int SettingId { get; set; }
    public string SettingKey { get; set; } = string.Empty;
    public string SettingValue { get; set; } = string.Empty;
    public string? Description { get; set; }
    public DateTime UpdatedAt { get; set; } = DateTime.UtcNow;
}

public class EmailNotification
{
    public int NotificationId { get; set; }
    public int? UserId { get; set; }
    public string Email { get; set; } = string.Empty;
    public string NotificationType { get; set; } = string.Empty;
    public string? Subject { get; set; }
    public string Status { get; set; } = "Pending";
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
    public DateTime? SentAt { get; set; }
    public string? ErrorMessage { get; set; }
}

public class RoleInfo
{
    public int RoleId { get; set; }
    public string RoleName { get; set; } = string.Empty;
    public string? Description { get; set; }
}

public class PermissionInfo
{
    public int PermissionId { get; set; }
    public string Code { get; set; } = string.Empty;
    public string? Description { get; set; }
}

public class AuditEntry
{
    public long LogId { get; set; }
    public DateTime Timestamp { get; set; } = DateTime.UtcNow;
    public int? UserId { get; set; }
    public string Action { get; set; } = string.Empty;
    public string? Resource { get; set; }
    public AuditResult Result { get; set; } = AuditResult.Allowed;
    public string? IpOrDevice { get; set; }
    public bool IsOverride { get; set; }
    public byte[]? PrevHash { get; set; }
    public byte[] EntryHash { get; set; } = Array.Empty<byte>();
}
