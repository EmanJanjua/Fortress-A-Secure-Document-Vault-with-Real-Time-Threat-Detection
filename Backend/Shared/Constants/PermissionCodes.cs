namespace Fortress.Shared.Constants;

/// <summary>
/// Canonical permission codes seeded in dbo.Permissions.Code.
/// </summary>
public static class PermissionCodes
{
    public const string UserManage = "USER_MANAGE";
    public const string UserLock = "USER_LOCK";
    public const string UserUnlock = "USER_UNLOCK";
    public const string RoleChange = "ROLE_CHANGE";
    public const string VaultCreate = "VAULT_CREATE";
    public const string VaultUpdate = "VAULT_UPDATE";
    public const string FileView = "FILE_VIEW";
    public const string FileUpload = "FILE_UPLOAD";
    public const string FileDownload = "FILE_DOWNLOAD";
    public const string FileShare = "FILE_SHARE";
    public const string ThreatView = "THREAT_VIEW";
    public const string AuditView = "AUDIT_VIEW";
    public const string AuditVerify = "AUDIT_VERIFY";
}
