using System.Data;
using Fortress.Shared.Api;
using Fortress.Shared.Constants;
using Fortress.Shared.Contracts;
using Fortress.Shared.Database;
using Fortress.Shared.Enums;
using Fortress.Shared.Exceptions;
using Fortress.Shared.Models;
using Fortress.Shared.Utilities;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.SqlClient;

namespace Fortress.Modules.Module01_UserRoleManagement;

// ==================== 1. DOMAIN MODELS (OOP INHERITANCE & POLYMORPHISM) ====================

/// <summary>
/// Abstract base User entity holding shared identity/security state and declaring role-specific contracts.
/// </summary>
public abstract class User : IUserPrincipal
{
    public int UserId { get; set; }
    public string FullName { get; set; } = string.Empty;
    public string Email { get; set; } = string.Empty;
    public string EmailNormalized { get; set; } = string.Empty;
    public byte[] PasswordHash { get; set; } = Array.Empty<byte>();
    public byte[] Salt { get; set; } = Array.Empty<byte>();
    public int RoleId { get; set; }
    public AccountStatus Status { get; set; } = AccountStatus.PendingVerification;
    public DateTime? ExpiryDate { get; set; }
    public int ThreatScore { get; set; }
    public byte FailedLoginAttempts { get; set; }
    public DateTime? LockoutExpiresAt { get; set; }
    public string? LockoutReason { get; set; }
    public DateTime? LockedAt { get; set; }
    public bool IsSystemAccount { get; set; }
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
    public DateTime? UpdatedAt { get; set; }
    public DateTime? LastLoginAt { get; set; }

    public abstract DashboardViewModel GetDashboard();
    public abstract IReadOnlyList<string> GetAllowedMenus();
    public virtual bool CanPerformSensitiveAction(string actionCode) => false;

    public bool IsActive() => Status == AccountStatus.Active;
    public bool IsLocked() => Status == AccountStatus.Locked;
    public bool IsInCooldown() => LockoutExpiresAt.HasValue && LockoutExpiresAt.Value > DateTime.UtcNow;
    public bool IsExpired() => ExpiryDate.HasValue && ExpiryDate.Value <= DateTime.UtcNow;

    public ThreatLevel GetThreatLevel() => ThreatScore switch
    {
        >= SecurityDefaults.CriticalThreatLimit => ThreatLevel.Critical,
        >= SecurityDefaults.SuspiciousThreatLimit => ThreatLevel.Suspicious,
        _ => ThreatLevel.Normal
    };

    public void IncreaseThreatScore(int points)
    {
        ThreatScore = Math.Clamp(ThreatScore + points, 0, 100);
        if (ThreatScore >= SecurityDefaults.CriticalThreatLimit && !IsSystemAccount)
        {
            Status = AccountStatus.Locked;
        }
    }

    public void DecayThreatScore(int points)
    {
        ThreatScore = Math.Clamp(ThreatScore - points, 0, 100);
    }
}

/// <summary>System Owner (RoleId = 1). Protected by TR_ProtectSuperUser; cannot be demoted or locked.</summary>
public class SuperUser : User
{
    public SuperUser()
    {
        RoleId = (int)UserRole.SuperUser;
        IsSystemAccount = true;
    }

    public override DashboardViewModel GetDashboard() => new()
    {
        RoleTitle = "Super User Control Center",
        WelcomeMessage = $"Welcome System Owner, {FullName}. Full administrative and override rights active.",
        StatusBadge = "Root Administrator",
        ThreatScore = ThreatScore,
        ThreatLevel = GetThreatLevel().ToString(),
        QuickActions = new[] { "User Management", "Role Assignment (OTP)", "Lock / Unlock Accounts", "Global Overrides Log", "System Settings" },
        KeyMetrics = new[] { "All Vaults Active", "All Accounts Governed", "Override Auditing Enabled" },
        ShowThreatAlert = true,
        ShowAuditVerifier = true,
        ShowVaultManagement = true,
        ShowUploadControl = true
    };

    public override IReadOnlyList<string> GetAllowedMenus() => new[]
    {
        "Dashboard", "User Management", "Vault Oversight", "Live Threat Telemetry", "Audit Log & Chain Verification", "System Settings"
    };

    public override bool CanPerformSensitiveAction(string actionCode) => true;
}

/// <summary>Security Administrator (RoleId = 2). Monitors threats and manages account lockouts.</summary>
public class SecurityAdmin : User
{
    public SecurityAdmin() { RoleId = (int)UserRole.SecurityAdmin; }

    public override DashboardViewModel GetDashboard() => new()
    {
        RoleTitle = "Security Operations Dashboard",
        WelcomeMessage = $"Security Analyst {FullName} active. Real-time threat surveillance engaged.",
        StatusBadge = "Security Operations",
        ThreatScore = ThreatScore,
        ThreatLevel = GetThreatLevel().ToString(),
        QuickActions = new[] { "Live Threat Dashboard", "Manage Account Locks", "Security Alerts Feed" },
        KeyMetrics = new[] { "Brute Force Surveillance", "Score Anomaly Detection" },
        ShowThreatAlert = true,
        ShowAuditVerifier = true,
        ShowVaultManagement = false,
        ShowUploadControl = false
    };

    public override IReadOnlyList<string> GetAllowedMenus() => new[]
    {
        "Dashboard", "Threat Telemetry", "Account Lockouts", "Audit Review"
    };

    public override bool CanPerformSensitiveAction(string actionCode) =>
        actionCode is PermissionCodes.UserLock or PermissionCodes.UserUnlock or PermissionCodes.ThreatView;
}

/// <summary>Vault Manager (RoleId = 3). Creates and administers secure vaults and VaultAccess permissions.</summary>
public class VaultManager : User
{
    public VaultManager() { RoleId = (int)UserRole.VaultManager; }

    public override DashboardViewModel GetDashboard() => new()
    {
        RoleTitle = "Vault Custodian Dashboard",
        WelcomeMessage = $"Vault Manager {FullName}. Manage secure containers and document policies.",
        StatusBadge = "Vault Custodian",
        ThreatScore = ThreatScore,
        ThreatLevel = GetThreatLevel().ToString(),
        QuickActions = new[] { "Create New Vault", "Configure Permissions", "Set Classification", "Upload Documents" },
        KeyMetrics = new[] { "Owned Vaults", "Active Classifications", "Document Access Grants" },
        ShowThreatAlert = false,
        ShowAuditVerifier = false,
        ShowVaultManagement = true,
        ShowUploadControl = true
    };

    public override IReadOnlyList<string> GetAllowedMenus() => new[]
    {
        "Dashboard", "My Vaults", "Create Vault", "Document Repository", "Access Delegation"
    };

    public override bool CanPerformSensitiveAction(string actionCode) =>
        actionCode is PermissionCodes.VaultCreate or PermissionCodes.VaultUpdate;
}

/// <summary>Regular Member (RoleId = 4). Collaborates inside permitted vaults per VaultAccess flags.</summary>
public class Member : User
{
    public Member() { RoleId = (int)UserRole.Member; }

    public override DashboardViewModel GetDashboard() => new()
    {
        RoleTitle = "Member Workspace",
        WelcomeMessage = $"Hello, {FullName}. Access your assigned document vaults and secure files.",
        StatusBadge = "Active Member",
        ThreatScore = ThreatScore,
        ThreatLevel = GetThreatLevel().ToString(),
        QuickActions = new[] { "Browse Accessible Files", "Upload Document", "Generate Share Link", "View My Activity" },
        KeyMetrics = new[] { "Authorized Vaults", "My Uploads", "Active Shared Links" },
        ShowThreatAlert = false,
        ShowAuditVerifier = false,
        ShowVaultManagement = false,
        ShowUploadControl = true
    };

    public override IReadOnlyList<string> GetAllowedMenus() => new[]
    {
        "Dashboard", "Accessible Vaults", "Upload Document", "My Shared Links", "My Activity"
    };
}

/// <summary>Guest User (RoleId = 5). Read-only external collaborator bound by ExpiryDate.</summary>
public class Guest : User
{
    public Guest() { RoleId = (int)UserRole.Guest; }

    public override DashboardViewModel GetDashboard() => new()
    {
        RoleTitle = "Guest Temporary Portal",
        WelcomeMessage = $"Welcome Guest {FullName}. You have limited, time-constrained access.",
        StatusBadge = "Temporary Guest",
        ThreatScore = ThreatScore,
        ThreatLevel = GetThreatLevel().ToString(),
        QuickActions = new[] { "View Shared File", "Download Permitted File" },
        KeyMetrics = new[] { $"Access Expires: {ExpiryDate?.ToString("yyyy-MM-dd HH:mm") ?? "N/A"}" },
        ShowThreatAlert = false,
        ShowAuditVerifier = false,
        ShowVaultManagement = false,
        ShowUploadControl = false
    };

    public override IReadOnlyList<string> GetAllowedMenus() => new[] { "Dashboard", "Shared Documents" };
}

/// <summary>Compliance Auditor (RoleId = 6). Read-only access to AuditLog verification and threat overview.</summary>
public class Auditor : User
{
    public Auditor() { RoleId = (int)UserRole.Auditor; }

    public override DashboardViewModel GetDashboard() => new()
    {
        RoleTitle = "Compliance & Audit Portal",
        WelcomeMessage = $"Auditor {FullName}. Independent compliance review and cryptographic chain verification.",
        StatusBadge = "Compliance Auditor",
        ThreatScore = ThreatScore,
        ThreatLevel = GetThreatLevel().ToString(),
        QuickActions = new[] { "Review Audit Trail", "Verify Hash Chain Integrity", "Security Telemetry Overview" },
        KeyMetrics = new[] { "Zero Document Exposure", "Deterministic Hash Verification" },
        ShowThreatAlert = true,
        ShowAuditVerifier = true,
        ShowVaultManagement = false,
        ShowUploadControl = false
    };

    public override IReadOnlyList<string> GetAllowedMenus() => new[]
    {
        "Dashboard", "Audit Trail", "Verify Hash Chain", "Threat Overview"
    };

    public override bool CanPerformSensitiveAction(string actionCode) =>
        actionCode is PermissionCodes.AuditView or PermissionCodes.AuditVerify;
}

public class Role
{
    public int RoleId { get; set; }
    public string RoleName { get; set; } = string.Empty;
    public string? Description { get; set; }
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
}

public class Permission
{
    public int PermissionId { get; set; }
    public string Code { get; set; } = string.Empty;
    public string? Description { get; set; }
}

// ==================== 2. FACTORY PATTERN ====================

/// <summary>
/// Instantiates the matching concrete User subclass based on RoleId.
/// </summary>
public static class UserFactory
{
    public static User CreateUser(
        int roleId,
        int userId,
        string fullName,
        string email,
        string emailNormalized,
        byte[] passwordHash,
        byte[] salt,
        AccountStatus status,
        int threatScore,
        bool isSystemAccount,
        DateTime? expiryDate,
        DateTime createdAt,
        DateTime? updatedAt,
        DateTime? lastLoginAt,
        byte failedLoginAttempts = 0,
        DateTime? lockoutExpiresAt = null,
        string? lockoutReason = null,
        DateTime? lockedAt = null)
    {
        User user = (UserRole)roleId switch
        {
            UserRole.SuperUser => new SuperUser(),
            UserRole.SecurityAdmin => new SecurityAdmin(),
            UserRole.VaultManager => new VaultManager(),
            UserRole.Member => new Member(),
            UserRole.Guest => new Guest(),
            UserRole.Auditor => new Auditor(),
            _ => throw new ArgumentOutOfRangeException(nameof(roleId), $"Unknown or unsupported RoleId: {roleId}")
        };

        user.UserId = userId;
        user.FullName = fullName;
        user.Email = email;
        user.EmailNormalized = emailNormalized;
        user.PasswordHash = passwordHash;
        user.Salt = salt;
        user.RoleId = roleId;
        user.Status = status;
        user.ThreatScore = threatScore;
        user.FailedLoginAttempts = failedLoginAttempts;
        user.LockoutExpiresAt = lockoutExpiresAt;
        user.LockoutReason = lockoutReason;
        user.LockedAt = lockedAt;
        user.IsSystemAccount = isSystemAccount;
        user.ExpiryDate = expiryDate;
        user.CreatedAt = createdAt;
        user.UpdatedAt = updatedAt;
        user.LastLoginAt = lastLoginAt;
        return user;
    }
}

// ==================== 3. DTOs ====================

public record CreateUserRequest(string FullName, string Email, string Password, int RoleId, DateTime? ExpiryDate);

public record UpdateUserRequest(string FullName, int RoleId, string Status, DateTime? ExpiryDate, string? StepUpOtp);

public record UpdateProfileRequest(string FullName);

public record LockUserRequest(string? Reason);

public record UnlockUserRequest(bool ResetThreatScore = true);

public record UserResponse(
    int UserId,
    string FullName,
    string Email,
    int RoleId,
    string RoleName,
    string Status,
    DateTime? ExpiryDate,
    int ThreatScore,
    byte FailedLoginAttempts,
    DateTime? LockoutExpiresAt,
    bool IsSystemAccount,
    DateTime CreatedAt,
    DateTime? LastLoginAt);

public record RoleMatrixResponse(
    IReadOnlyList<Role> Roles,
    IReadOnlyList<Permission> Permissions,
    Dictionary<int, IReadOnlyList<string>> RolePermissions);

// ==================== 4. INTERFACES ====================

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

public interface IRoleRepository
{
    IReadOnlyList<Role> GetAllRoles();
    IReadOnlyList<Permission> GetAllPermissions();
    Dictionary<int, IReadOnlyList<string>> GetRolePermissionsMap();
}

public interface IUserService
{
    IReadOnlyList<UserResponse> GetAllUsers(User actor);
    UserResponse GetUserById(User actor, int targetUserId);
    UserResponse CreateUser(User actor, CreateUserRequest request);
    UserResponse UpdateUser(User actor, int targetUserId, UpdateUserRequest request);
    UserResponse UpdateMyProfile(User actor, UpdateProfileRequest request);
    void LockUser(User actor, int targetUserId, string? reason);
    void UnlockUser(User actor, int targetUserId, bool resetThreatScore);
    RoleMatrixResponse GetRoleMatrix(User actor);
}

// ==================== 5. ADO.NET REPOSITORIES ====================

/// <summary>
/// Parameterized ADO.NET repository for dbo.Users, dbo.LoginAttempts, and dbo.sp_GetUserPermissions.
/// </summary>
public class UserRepository : BaseRepository, IUserRepository
{
    public UserRepository(DatabaseConnection db) : base(db) { }

    public User? GetById(int userId)
    {
        const string sql = "SELECT * FROM dbo.Users WHERE UserId = @UserId;";
        return ExecuteReaderSingle(sql, MapUser, new[] { new SqlParameter("@UserId", SqlDbType.Int) { Value = userId } });
    }

    public User? GetByEmail(string email)
    {
        const string sql = "SELECT * FROM dbo.Users WHERE EmailNormalized = @EmailNormalized;";
        var parameters = new[] { new SqlParameter("@EmailNormalized", SqlDbType.NVarChar, 254) { Value = email.Trim().ToUpperInvariant() } };
        return ExecuteReaderSingle(sql, MapUser, parameters);
    }

    public int Insert(User user)
    {
        const string sql = @"
            INSERT INTO dbo.Users
            (
                FullName, Email, EmailNormalized, PasswordHash, Salt, RoleId, Status,
                ExpiryDate, ThreatScore, IsSystemAccount, CreatedAt
            )
            VALUES
            (
                @FullName, @Email, @EmailNormalized, @PasswordHash, @Salt, @RoleId, @Status,
                @ExpiryDate, @ThreatScore, @IsSystemAccount, SYSUTCDATETIME()
            );
            SELECT CAST(SCOPE_IDENTITY() AS INT);";

        var parameters = new[]
        {
            new SqlParameter("@FullName", SqlDbType.NVarChar, 100) { Value = user.FullName },
            new SqlParameter("@Email", SqlDbType.NVarChar, 254) { Value = user.Email },
            new SqlParameter("@EmailNormalized", SqlDbType.NVarChar, 254) { Value = user.EmailNormalized },
            new SqlParameter("@PasswordHash", SqlDbType.VarBinary, 64) { Value = user.PasswordHash },
            new SqlParameter("@Salt", SqlDbType.VarBinary, 32) { Value = user.Salt },
            new SqlParameter("@RoleId", SqlDbType.Int) { Value = user.RoleId },
            new SqlParameter("@Status", SqlDbType.NVarChar, 25) { Value = user.Status.ToString() },
            new SqlParameter("@ExpiryDate", SqlDbType.DateTime2) { Value = (object?)user.ExpiryDate ?? DBNull.Value },
            new SqlParameter("@ThreatScore", SqlDbType.Int) { Value = user.ThreatScore },
            new SqlParameter("@IsSystemAccount", SqlDbType.Bit) { Value = user.IsSystemAccount }
        };

        user.UserId = ExecuteScalar<int>(sql, parameters);
        return user.UserId;
    }

    public void Update(User user)
    {
        const string sql = @"
            UPDATE dbo.Users
            SET FullName = @FullName,
                RoleId = @RoleId,
                Status = @Status,
                ThreatScore = @ThreatScore,
                ExpiryDate = @ExpiryDate,
                UpdatedAt = SYSUTCDATETIME()
            WHERE UserId = @UserId;";

        var parameters = new[]
        {
            new SqlParameter("@UserId", SqlDbType.Int) { Value = user.UserId },
            new SqlParameter("@FullName", SqlDbType.NVarChar, 100) { Value = user.FullName },
            new SqlParameter("@RoleId", SqlDbType.Int) { Value = user.RoleId },
            new SqlParameter("@Status", SqlDbType.NVarChar, 25) { Value = user.Status.ToString() },
            new SqlParameter("@ThreatScore", SqlDbType.Int) { Value = user.ThreatScore },
            new SqlParameter("@ExpiryDate", SqlDbType.DateTime2) { Value = (object?)user.ExpiryDate ?? DBNull.Value }
        };

        ExecuteNonQuery(sql, parameters);
    }

    public void UpdatePassword(int userId, byte[] passwordHash, byte[] salt)
    {
        const string sql = @"
            UPDATE dbo.Users
            SET PasswordHash = @PasswordHash,
                Salt = @Salt,
                UpdatedAt = SYSUTCDATETIME()
            WHERE UserId = @UserId;";
        var parameters = new[]
        {
            new SqlParameter("@UserId", SqlDbType.Int) { Value = userId },
            new SqlParameter("@PasswordHash", SqlDbType.VarBinary, 64) { Value = passwordHash },
            new SqlParameter("@Salt", SqlDbType.VarBinary, 32) { Value = salt }
        };
        ExecuteNonQuery(sql, parameters);
    }

    public void UpdateStatus(int userId, string status)
    {
        const string sql = @"
            UPDATE dbo.Users
            SET Status = @Status,
                LockoutReason = CASE WHEN @Status = 'Active' THEN NULL ELSE LockoutReason END,
                LockedAt = CASE WHEN @Status = 'Active' THEN NULL ELSE LockedAt END,
                UpdatedAt = SYSUTCDATETIME()
            WHERE UserId = @UserId;";
        var parameters = new[]
        {
            new SqlParameter("@UserId", SqlDbType.Int) { Value = userId },
            new SqlParameter("@Status", SqlDbType.NVarChar, 25) { Value = status }
        };
        ExecuteNonQuery(sql, parameters);
    }

    public void LockUser(int userId, string? reason)
    {
        const string sql = @"
            UPDATE dbo.Users
            SET Status = 'Locked',
                LockoutReason = @Reason,
                LockedAt = SYSUTCDATETIME(),
                UpdatedAt = SYSUTCDATETIME()
            WHERE UserId = @UserId AND IsSystemAccount = 0;";
        var parameters = new[]
        {
            new SqlParameter("@UserId", SqlDbType.Int) { Value = userId },
            new SqlParameter("@Reason", SqlDbType.NVarChar, 255) { Value = (object?)reason ?? DBNull.Value }
        };
        ExecuteNonQuery(sql, parameters);
    }

    public void UpdateFailedLoginState(int userId, byte failedAttempts, DateTime? lockoutExpiresAt)
    {
        const string sql = @"
            UPDATE dbo.Users
            SET FailedLoginAttempts = @FailedAttempts,
                LockoutExpiresAt = @LockoutExpiresAt,
                UpdatedAt = SYSUTCDATETIME()
            WHERE UserId = @UserId;";
        var parameters = new[]
        {
            new SqlParameter("@UserId", SqlDbType.Int) { Value = userId },
            new SqlParameter("@FailedAttempts", SqlDbType.TinyInt) { Value = failedAttempts },
            new SqlParameter("@LockoutExpiresAt", SqlDbType.DateTime2) { Value = (object?)lockoutExpiresAt ?? DBNull.Value }
        };
        ExecuteNonQuery(sql, parameters);
    }

    public void UpdateLastLogin(int userId)
    {
        const string sql = "UPDATE dbo.Users SET LastLoginAt = SYSUTCDATETIME(), UpdatedAt = SYSUTCDATETIME() WHERE UserId = @UserId;";
        ExecuteNonQuery(sql, new[] { new SqlParameter("@UserId", SqlDbType.Int) { Value = userId } });
    }

    public void UpdateThreatScore(int userId, int threatScore)
    {
        const string sql = "UPDATE dbo.Users SET ThreatScore = @ThreatScore, UpdatedAt = SYSUTCDATETIME() WHERE UserId = @UserId;";
        var parameters = new[]
        {
            new SqlParameter("@UserId", SqlDbType.Int) { Value = userId },
            new SqlParameter("@ThreatScore", SqlDbType.Int) { Value = threatScore }
        };
        ExecuteNonQuery(sql, parameters);
    }

    public void RecordLoginAttempt(int? userId, string email, bool success, string? deviceName, string? ipAddress)
    {
        const string sql = @"
            INSERT INTO dbo.LoginAttempts (UserId, Email, Success, Timestamp, DeviceName, IpAddress)
            VALUES (@UserId, @Email, @Success, SYSUTCDATETIME(), @DeviceName, @IpAddress);";

        var parameters = new[]
        {
            new SqlParameter("@UserId", SqlDbType.Int) { Value = (object?)userId ?? DBNull.Value },
            new SqlParameter("@Email", SqlDbType.NVarChar, 254) { Value = email },
            new SqlParameter("@Success", SqlDbType.Bit) { Value = success },
            new SqlParameter("@DeviceName", SqlDbType.NVarChar, 150) { Value = (object?)deviceName ?? DBNull.Value },
            new SqlParameter("@IpAddress", SqlDbType.NVarChar, 45) { Value = (object?)ipAddress ?? DBNull.Value }
        };

        ExecuteNonQuery(sql, parameters);
    }

    public IReadOnlyList<User> GetAll() => ExecuteReader("SELECT * FROM dbo.Users ORDER BY UserId ASC;", MapUser);

    public IReadOnlyList<string> GetUserPermissions(int userId)
    {
        const string sql = "EXEC dbo.sp_GetUserPermissions @UserId = @UserId;";
        var parameters = new[] { new SqlParameter("@UserId", SqlDbType.Int) { Value = userId } };
        return ExecuteReader(sql, rdr => rdr.GetString(rdr.GetOrdinal("Code")), parameters);
    }

    private static User MapUser(SqlDataReader rdr)
    {
        int roleId = rdr.GetInt32(rdr.GetOrdinal("RoleId"));
        int userId = rdr.GetInt32(rdr.GetOrdinal("UserId"));
        string fullName = rdr.GetString(rdr.GetOrdinal("FullName"));
        string email = rdr.GetString(rdr.GetOrdinal("Email"));
        string emailNormalized = rdr.GetString(rdr.GetOrdinal("EmailNormalized"));
        byte[] passwordHash = (byte[])rdr["PasswordHash"];
        byte[] salt = (byte[])rdr["Salt"];
        Enum.TryParse<AccountStatus>(rdr.GetString(rdr.GetOrdinal("Status")), out var status);
        int threatScore = rdr.GetInt32(rdr.GetOrdinal("ThreatScore"));
        bool isSystemAccount = rdr.GetBoolean(rdr.GetOrdinal("IsSystemAccount"));
        DateTime? expiryDate = rdr.IsDBNull(rdr.GetOrdinal("ExpiryDate")) ? null : DateTime.SpecifyKind(rdr.GetDateTime(rdr.GetOrdinal("ExpiryDate")), DateTimeKind.Utc);
        DateTime createdAt = DateTime.SpecifyKind(rdr.GetDateTime(rdr.GetOrdinal("CreatedAt")), DateTimeKind.Utc);
        DateTime? updatedAt = rdr.IsDBNull(rdr.GetOrdinal("UpdatedAt")) ? null : DateTime.SpecifyKind(rdr.GetDateTime(rdr.GetOrdinal("UpdatedAt")), DateTimeKind.Utc);
        DateTime? lastLoginAt = rdr.IsDBNull(rdr.GetOrdinal("LastLoginAt")) ? null : DateTime.SpecifyKind(rdr.GetDateTime(rdr.GetOrdinal("LastLoginAt")), DateTimeKind.Utc);

        byte failedAttempts = rdr.HasColumn("FailedLoginAttempts") && !rdr.IsDBNull(rdr.GetOrdinal("FailedLoginAttempts"))
            ? rdr.GetByte(rdr.GetOrdinal("FailedLoginAttempts")) : (byte)0;
        DateTime? lockoutExpiresAt = rdr.HasColumn("LockoutExpiresAt") && !rdr.IsDBNull(rdr.GetOrdinal("LockoutExpiresAt"))
            ? DateTime.SpecifyKind(rdr.GetDateTime(rdr.GetOrdinal("LockoutExpiresAt")), DateTimeKind.Utc) : null;
        string? lockoutReason = rdr.HasColumn("LockoutReason") && !rdr.IsDBNull(rdr.GetOrdinal("LockoutReason"))
            ? rdr.GetString(rdr.GetOrdinal("LockoutReason")) : null;
        DateTime? lockedAt = rdr.HasColumn("LockedAt") && !rdr.IsDBNull(rdr.GetOrdinal("LockedAt"))
            ? DateTime.SpecifyKind(rdr.GetDateTime(rdr.GetOrdinal("LockedAt")), DateTimeKind.Utc) : null;

        return UserFactory.CreateUser(
            roleId, userId, fullName, email, emailNormalized, passwordHash, salt,
            status, threatScore, isSystemAccount, expiryDate, createdAt, updatedAt, lastLoginAt,
            failedAttempts, lockoutExpiresAt, lockoutReason, lockedAt);
    }
}

/// <summary>
/// Reads RBAC roles, permissions, and the RolePermissions matrix from SQL Server using ADO.NET.
/// </summary>
public class RoleRepository : BaseRepository, IRoleRepository
{
    public RoleRepository(DatabaseConnection db) : base(db) { }

    public IReadOnlyList<Role> GetAllRoles() =>
        ExecuteReader("SELECT RoleId, RoleName, Description, CreatedAt FROM dbo.Roles ORDER BY RoleId ASC;", MapRole);

    public IReadOnlyList<Permission> GetAllPermissions() =>
        ExecuteReader("SELECT PermissionId, Code, Description FROM dbo.Permissions ORDER BY PermissionId ASC;", MapPermission);

    public Dictionary<int, IReadOnlyList<string>> GetRolePermissionsMap()
    {
        const string sql = @"
            SELECT RP.RoleId, P.Code
            FROM dbo.RolePermissions RP
            INNER JOIN dbo.Permissions P ON RP.PermissionId = P.PermissionId
            ORDER BY RP.RoleId ASC, P.PermissionId ASC;";

        IReadOnlyList<RolePermissionRow> rows = ExecuteReader(sql, MapRolePermissionRow);
        var groupedByRole = new Dictionary<int, List<string>>();

        foreach (RolePermissionRow row in rows)
        {
            if (!groupedByRole.ContainsKey(row.RoleId))
                groupedByRole[row.RoleId] = new List<string>();
            groupedByRole[row.RoleId].Add(row.Code);
        }

        var result = new Dictionary<int, IReadOnlyList<string>>();
        foreach (var entry in groupedByRole)
            result[entry.Key] = entry.Value;
        return result;
    }

    private static Role MapRole(SqlDataReader reader)
    {
        int descIdx = reader.GetOrdinal("Description");
        string? description = reader.IsDBNull(descIdx) ? null : reader.GetString(descIdx);

        DateTime createdAt = DateTime.UtcNow;
        if (reader.HasColumn("CreatedAt"))
        {
            int createdIdx = reader.GetOrdinal("CreatedAt");
            if (!reader.IsDBNull(createdIdx))
                createdAt = DateTime.SpecifyKind(reader.GetDateTime(createdIdx), DateTimeKind.Utc);
        }

        return new Role
        {
            RoleId = reader.GetInt32(reader.GetOrdinal("RoleId")),
            RoleName = reader.GetString(reader.GetOrdinal("RoleName")),
            Description = description,
            CreatedAt = createdAt
        };
    }

    private static Permission MapPermission(SqlDataReader reader)
    {
        int descIdx = reader.GetOrdinal("Description");
        return new Permission
        {
            PermissionId = reader.GetInt32(reader.GetOrdinal("PermissionId")),
            Code = reader.GetString(reader.GetOrdinal("Code")),
            Description = reader.IsDBNull(descIdx) ? null : reader.GetString(descIdx)
        };
    }

    private static RolePermissionRow MapRolePermissionRow(SqlDataReader reader) => new()
    {
        RoleId = reader.GetInt32(reader.GetOrdinal("RoleId")),
        Code = reader.GetString(reader.GetOrdinal("Code"))
    };

    private sealed class RolePermissionRow
    {
        public int RoleId { get; set; }
        public string Code { get; set; } = string.Empty;
    }
}

// ==================== 6. BUSINESS SERVICE ====================

/// <summary>
/// Business service handling User CRUD, RBAC permission checks, Super User safeguards, and Lock/Unlock operations.
/// </summary>
public class UserService : IUserService
{
    private readonly IUserRepository _userRepository;
    private readonly IRoleRepository _roleRepository;
    private readonly IAccessGuard _accessGuard;
    private readonly IOtpService _otpService;
    private readonly IUserSessionRevoker _sessionRevoker;
    private readonly IAuditLogger _auditLogger;

    public UserService(
        IUserRepository userRepository,
        IRoleRepository roleRepository,
        IAccessGuard accessGuard,
        IOtpService otpService,
        IUserSessionRevoker sessionRevoker,
        IAuditLogger auditLogger)
    {
        _userRepository = userRepository ?? throw new ArgumentNullException(nameof(userRepository));
        _roleRepository = roleRepository ?? throw new ArgumentNullException(nameof(roleRepository));
        _accessGuard = accessGuard ?? throw new ArgumentNullException(nameof(accessGuard));
        _otpService = otpService ?? throw new ArgumentNullException(nameof(otpService));
        _sessionRevoker = sessionRevoker ?? throw new ArgumentNullException(nameof(sessionRevoker));
        _auditLogger = auditLogger ?? throw new ArgumentNullException(nameof(auditLogger));
    }

    public IReadOnlyList<UserResponse> GetAllUsers(User actor)
    {
        if (actor == null) throw new ArgumentNullException(nameof(actor));

        var perms = _userRepository.GetUserPermissions(actor.UserId);
        string requiredPerm = actor.RoleId == (int)UserRole.VaultManager
            ? PermissionCodes.VaultCreate
            : (!actor.IsSystemAccount && !perms.Contains(PermissionCodes.UserManage, StringComparer.OrdinalIgnoreCase) && perms.Contains(PermissionCodes.UserLock, StringComparer.OrdinalIgnoreCase)
                ? PermissionCodes.UserLock
                : PermissionCodes.UserManage);

        if (!_accessGuard.Check(actor, requiredPerm, "Users:List"))
            throw new AccessDeniedException("Permission denied to inspect user directory.", requiredPerm, "Users:List");

        bool includeSecurityDetails = actor.IsSystemAccount
            || actor.RoleId == (int)UserRole.SuperUser
            || actor.RoleId == (int)UserRole.SecurityAdmin;

        IReadOnlyList<User> allUsers = _userRepository.GetAll();
        var responseList = new List<UserResponse>();
        foreach (User user in allUsers)
            responseList.Add(MapResponse(user, includeSecurityDetails));
        return responseList;
    }

    public UserResponse GetUserById(User actor, int targetUserId)
    {
        bool isSelf = actor.UserId == targetUserId;
        var perms = _userRepository.GetUserPermissions(actor.UserId);
        string requiredPerm = actor.IsSystemAccount || perms.Contains(PermissionCodes.UserManage, StringComparer.OrdinalIgnoreCase)
            ? PermissionCodes.UserManage
            : (perms.Contains(PermissionCodes.UserLock, StringComparer.OrdinalIgnoreCase)
                ? PermissionCodes.UserLock
                : (perms.Contains(PermissionCodes.ThreatView, StringComparer.OrdinalIgnoreCase)
                    ? PermissionCodes.ThreatView
                    : PermissionCodes.UserManage));

        if (!isSelf && !_accessGuard.Check(actor, requiredPerm, $"User:{targetUserId}"))
            throw new AccessDeniedException("Permission denied to view user profile.", requiredPerm, $"User:{targetUserId}");

        User targetUser = _userRepository.GetById(targetUserId)
            ?? throw new KeyNotFoundException($"User #{targetUserId} was not found.");

        return MapResponse(targetUser, includeSecurityDetails: true);
    }

    public UserResponse CreateUser(User actor, CreateUserRequest request)
    {
        if (!_accessGuard.Check(actor, PermissionCodes.UserManage, request.Email))
            throw new AccessDeniedException("Super User permission required to create accounts.", PermissionCodes.UserManage, request.Email);

        if (string.IsNullOrWhiteSpace(request.FullName)
            || string.IsNullOrWhiteSpace(request.Email)
            || string.IsNullOrWhiteSpace(request.Password)
            || request.Password.Length < SecurityDefaults.MinimumPasswordLength)
        {
            throw new ArgumentException($"FullName, valid Email, and Password (>= {SecurityDefaults.MinimumPasswordLength} chars) are required.");
        }

        string email = request.Email.Trim();
        string normalizedEmail = email.ToUpperInvariant();
        if (!email.Contains('@') || !email.Contains('.'))
            throw new ArgumentException("A valid email address is required.", nameof(request.Email));

        if (!Enum.IsDefined(typeof(UserRole), request.RoleId))
            throw new ArgumentException("Invalid RoleId.");

        if (_userRepository.GetByEmail(normalizedEmail) != null)
            throw new FortressException("DUPLICATE_EMAIL: An account with this email already exists.");

        byte[] salt = CryptoHelper.GenerateSalt(32);
        byte[] passwordHash = CryptoHelper.HashPassword(request.Password, salt);

        User newUser = UserFactory.CreateUser(
            request.RoleId, 0, request.FullName.Trim(), email, normalizedEmail,
            passwordHash, salt, AccountStatus.Active, 0, false, request.ExpiryDate,
            DateTime.UtcNow, null, null);

        newUser.UserId = _userRepository.Insert(newUser);
        _auditLogger.Log(actor.UserId, "USER_CREATED", $"UserId:{newUser.UserId}|{newUser.Email}", AuditResult.Allowed);
        return MapResponse(newUser, includeSecurityDetails: true);
    }

    public UserResponse UpdateUser(User actor, int targetUserId, UpdateUserRequest request)
    {
        if (!_accessGuard.Check(actor, PermissionCodes.UserManage, $"User:{targetUserId}"))
            throw new AccessDeniedException("Permission denied to edit user.", PermissionCodes.UserManage, $"User:{targetUserId}");

        User targetUser = _userRepository.GetById(targetUserId)
            ?? throw new KeyNotFoundException($"User #{targetUserId} was not found.");

        if (targetUser.IsSystemAccount && request.RoleId != targetUser.RoleId)
            throw new AccessDeniedException("Protected Super User role cannot be demoted or changed.", PermissionCodes.RoleChange, $"User:{targetUserId}");

        int previousRoleId = targetUser.RoleId;
        bool roleChanged = request.RoleId != previousRoleId;
        bool roleOtpBypassed = false;

        if (roleChanged && !actor.IsSystemAccount)
        {
            if (!_accessGuard.Check(actor, PermissionCodes.RoleChange, $"User:{targetUserId}"))
                throw new AccessDeniedException("ROLE_CHANGE permission required.", PermissionCodes.RoleChange, $"User:{targetUserId}");

            if (string.IsNullOrWhiteSpace(request.StepUpOtp))
                throw new AccessDeniedException("Role changes require Step-Up OTP verification.", PermissionCodes.RoleChange, $"User:{targetUserId}");

            _otpService.VerifyOtp(actor.UserId, OtpPurpose.SENSITIVE_ACTION, request.StepUpOtp);
        }
        else if (roleChanged && actor.IsSystemAccount && string.IsNullOrWhiteSpace(request.StepUpOtp))
        {
            roleOtpBypassed = true;
        }

        if (!Enum.IsDefined(typeof(UserRole), request.RoleId))
            throw new ArgumentException("Invalid RoleId.");

        if (!Enum.TryParse<AccountStatus>(request.Status, true, out AccountStatus parsedStatus))
            throw new ArgumentException("Invalid AccountStatus.");

        if (!string.IsNullOrWhiteSpace(request.FullName))
            targetUser.FullName = request.FullName.Trim();

        targetUser.RoleId = request.RoleId;
        targetUser.ExpiryDate = request.ExpiryDate;
        targetUser.Status = targetUser.IsSystemAccount ? AccountStatus.Active : parsedStatus;

        _userRepository.Update(targetUser);
        if (roleChanged)
        {
            _auditLogger.Log(
                actor.UserId,
                "ROLE_CHANGED",
                $"UserId:{targetUserId}|{RoleNames.FromRoleId(previousRoleId)}->{RoleNames.FromRoleId(targetUser.RoleId)}",
                AuditResult.Allowed,
                null,
                roleOtpBypassed);
        }
        _auditLogger.Log(actor.UserId, "USER_UPDATED", $"UserId:{targetUserId}|Role:{targetUser.RoleId}|Status:{targetUser.Status}", AuditResult.Allowed, null, roleOtpBypassed);
        return MapResponse(targetUser, includeSecurityDetails: true);
    }

    public UserResponse UpdateMyProfile(User actor, UpdateProfileRequest request)
    {
        if (string.IsNullOrWhiteSpace(request.FullName))
            throw new ArgumentException("FullName cannot be empty.");

        actor.FullName = request.FullName.Trim();
        _userRepository.Update(actor);
        _auditLogger.Log(actor.UserId, "PROFILE_UPDATE", actor.Email, AuditResult.Allowed);
        return MapResponse(actor, includeSecurityDetails: true);
    }

    public void LockUser(User actor, int targetUserId, string? reason)
    {
        if (!_accessGuard.Check(actor, PermissionCodes.UserLock, $"User:{targetUserId}"))
            throw new AccessDeniedException("USER_LOCK permission required.", PermissionCodes.UserLock, $"User:{targetUserId}");

        User targetUser = _userRepository.GetById(targetUserId)
            ?? throw new KeyNotFoundException($"User #{targetUserId} was not found.");

        if (targetUser.IsSystemAccount)
        {
            _auditLogger.Log(actor.UserId, "ACCOUNT_LOCKED", $"UserId:{targetUserId}|Protected SuperUser", AuditResult.Denied);
            throw new AccessDeniedException("The system Super User cannot be locked.", PermissionCodes.UserLock, $"User:{targetUserId}");
        }

        string resolvedReason = string.IsNullOrWhiteSpace(reason) ? "Security administrator lock" : reason.Trim();
        _userRepository.LockUser(targetUserId, resolvedReason);
        _sessionRevoker.RevokeAllForUser(targetUserId);
        _auditLogger.Log(actor.UserId, "ACCOUNT_LOCKED", $"UserId:{targetUserId}|{resolvedReason}", AuditResult.Allowed);
    }

    public void UnlockUser(User actor, int targetUserId, bool resetThreatScore)
    {
        if (!_accessGuard.Check(actor, PermissionCodes.UserUnlock, $"User:{targetUserId}"))
            throw new AccessDeniedException("USER_UNLOCK permission required.", PermissionCodes.UserUnlock, $"User:{targetUserId}");

        if (_userRepository.GetById(targetUserId) == null)
            throw new KeyNotFoundException($"User #{targetUserId} was not found.");

        if (resetThreatScore)
            _userRepository.UpdateThreatScore(targetUserId, 0);

        _userRepository.UpdateStatus(targetUserId, AccountStatus.Active.ToString());
        _userRepository.UpdateFailedLoginState(targetUserId, 0, null);

        _auditLogger.Log(actor.UserId, "ACCOUNT_UNLOCKED", $"UserId:{targetUserId}|ResetScore:{resetThreatScore}", AuditResult.Allowed);
    }

    public RoleMatrixResponse GetRoleMatrix(User actor)
    {
        if (!_accessGuard.Check(actor, PermissionCodes.UserManage, "Roles:Matrix"))
            throw new AccessDeniedException("Super User permission required to inspect Role Matrix.", PermissionCodes.UserManage, "Roles:Matrix");

        return new RoleMatrixResponse(
            _roleRepository.GetAllRoles(),
            _roleRepository.GetAllPermissions(),
            _roleRepository.GetRolePermissionsMap());
    }

    public static UserResponse MapResponse(User user, bool includeSecurityDetails)
    {
        int threatScore = includeSecurityDetails ? user.ThreatScore : 0;
        byte failedAttempts = includeSecurityDetails ? user.FailedLoginAttempts : (byte)0;
        DateTime? lockoutExpiresAt = includeSecurityDetails ? user.LockoutExpiresAt : null;

        return new UserResponse(
            user.UserId,
            user.FullName,
            user.Email,
            user.RoleId,
            RoleNames.FromRoleId(user.RoleId),
            user.Status.ToString(),
            user.ExpiryDate,
            threatScore,
            failedAttempts,
            lockoutExpiresAt,
            user.IsSystemAccount,
            user.CreatedAt,
            user.LastLoginAt);
    }
}

// ==================== 7. WEB API CONTROLLERS ====================

[ApiController]
[RequireAuth]
[Route("api/[controller]")]
public class UsersController : ControllerBase
{
    private readonly IUserService _userService;
    private readonly IUserRepository? _userRepository;
    private readonly DatabaseConnection? _db;

    public UsersController(
        IUserService userService,
        IUserRepository? userRepository = null,
        DatabaseConnection? db = null)
    {
        _userService = userService;
        _userRepository = userRepository;
        _db = db;
    }

    [HttpGet]
    public IActionResult GetUsers()
    {
        var actor = CurrentUser();
        if (actor == null) return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        ExpireOverdueGuests();
        return Ok(_userService.GetAllUsers(actor));
    }

    [HttpGet("{userId:int}")]
    public IActionResult GetUserById(int userId)
    {
        var actor = CurrentUser();
        if (actor == null) return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        ExpireOverdueGuests();

        try
        {
            var u = _userService.GetUserById(actor, userId);
            var permissions = _userRepository?.GetUserPermissions(userId) ?? Array.Empty<string>();
            var threatEvents = LoadRecentThreatEvents(userId);
            var loginAttempts = LoadRecentLoginAttempts(userId);

            return Ok(new
            {
                u.UserId,
                u.FullName,
                u.Email,
                u.RoleId,
                u.RoleName,
                u.Status,
                u.ExpiryDate,
                u.ThreatScore,
                u.FailedLoginAttempts,
                u.LockoutExpiresAt,
                u.IsSystemAccount,
                u.CreatedAt,
                u.LastLoginAt,
                permissions,
                threatEvents,
                loginAttempts
            });
        }
        catch (KeyNotFoundException ex) { return NotFound(new ApiErrorResponse(404, "NOT_FOUND", ex.Message)); }
    }

    private List<object> LoadRecentThreatEvents(int userId)
    {
        var list = new List<object>();
        if (_db == null) return list;

        try
        {
            using var conn = _db.CreateAndOpenConnection();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = @"
                SELECT TOP 20 EventId, EventType, Points, Description, CreatedAt
                FROM dbo.ThreatEvents
                WHERE UserId = @UserId
                ORDER BY CreatedAt DESC;";
            cmd.Parameters.AddWithValue("@UserId", userId);

            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                list.Add(new
                {
                    eventId = reader.GetInt32(0),
                    eventType = reader.GetString(1),
                    points = reader.GetInt32(2),
                    description = reader.IsDBNull(3) ? "" : reader.GetString(3),
                    createdAt = DateTime.SpecifyKind(reader.GetDateTime(4), DateTimeKind.Utc)
                });
            }
        }
        catch { /* Keep user details accessible if table empty */ }

        return list;
    }

    private List<object> LoadRecentLoginAttempts(int userId)
    {
        var list = new List<object>();
        if (_db == null) return list;

        try
        {
            using var conn = _db.CreateAndOpenConnection();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = @"
                SELECT TOP 20 AttemptId, Success, DeviceName, IpAddress, Timestamp
                FROM dbo.LoginAttempts
                WHERE UserId = @UserId
                ORDER BY Timestamp DESC;";
            cmd.Parameters.AddWithValue("@UserId", userId);

            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                list.Add(new
                {
                    attemptId = reader.GetInt32(0),
                    success = reader.GetBoolean(1),
                    deviceName = reader.IsDBNull(2) ? "Unknown" : reader.GetString(2),
                    ipAddress = reader.IsDBNull(3) ? "" : reader.GetString(3),
                    timestamp = DateTime.SpecifyKind(reader.GetDateTime(4), DateTimeKind.Utc)
                });
            }
        }
        catch { /* Keep user details accessible if table empty */ }

        return list;
    }

    [HttpPost]
    public IActionResult CreateUser([FromBody] CreateUserRequest req)
    {
        var actor = CurrentUser();
        if (actor == null) return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        try
        {
            return StatusCode(StatusCodes.Status201Created, _userService.CreateUser(actor, req));
        }
        catch (FortressException ex) when (ex.Message.StartsWith("DUPLICATE_EMAIL:", StringComparison.Ordinal))
        {
            return Conflict(new ApiErrorResponse(409, "CONFLICT", "An account with this email already exists."));
        }
    }

    [HttpPut("{userId:int}")]
    public IActionResult UpdateUser(int userId, [FromBody] UpdateUserRequest req)
    {
        var actor = CurrentUser();
        if (actor == null) return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        try { return Ok(_userService.UpdateUser(actor, userId, req)); }
        catch (KeyNotFoundException ex) { return NotFound(new ApiErrorResponse(404, "NOT_FOUND", ex.Message)); }
    }

    [HttpPut("me")]
    public IActionResult UpdateMyProfile([FromBody] UpdateProfileRequest req)
    {
        var actor = CurrentUser();
        if (actor == null) return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));
        return Ok(_userService.UpdateMyProfile(actor, req));
    }

    [HttpPost("{userId:int}/lock")]
    public IActionResult LockUser(int userId, [FromBody] LockUserRequest? req)
    {
        var actor = CurrentUser();
        if (actor == null) return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        try
        {
            _userService.LockUser(actor, userId, req?.Reason);
            return Ok(new { locked = true, userId, status = AccountStatus.Locked.ToString() });
        }
        catch (KeyNotFoundException ex) { return NotFound(new ApiErrorResponse(404, "NOT_FOUND", ex.Message)); }
    }

    [HttpPost("{userId:int}/unlock")]
    public IActionResult UnlockUser(int userId, [FromBody] UnlockUserRequest? req)
    {
        var actor = CurrentUser();
        if (actor == null) return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        try
        {
            _userService.UnlockUser(actor, userId, req?.ResetThreatScore ?? true);
            return Ok(new { unlocked = true, userId, status = AccountStatus.Active.ToString() });
        }
        catch (KeyNotFoundException ex) { return NotFound(new ApiErrorResponse(404, "NOT_FOUND", ex.Message)); }
    }

    private User? CurrentUser() => HttpContext.Items[SecurityDefaults.CurrentUserItemKey] as User;

    private void ExpireOverdueGuests()
    {
        if (_db == null)
            return;

        try
        {
            using var conn = _db.CreateAndOpenConnection();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = @"
                UPDATE dbo.Users
                SET Status = 'Expired',
                    UpdatedAt = SYSUTCDATETIME()
                WHERE RoleId = 5
                  AND Status = 'Active'
                  AND ExpiryDate IS NOT NULL
                  AND ExpiryDate <= SYSUTCDATETIME();";
            cmd.ExecuteNonQuery();
        }
        catch
        {
            // Preserve directory availability if guest expiry update cannot execute.
        }
    }
}

[ApiController]
[RequireAuth]
[Route("api/[controller]")]
public class RolesController : ControllerBase
{
    private readonly IUserService _userService;

    public RolesController(IUserService userService) => _userService = userService;

    [HttpGet("matrix")]
    public IActionResult GetRoleMatrix()
    {
        var actor = HttpContext.Items[SecurityDefaults.CurrentUserItemKey] as User;
        if (actor == null) return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));
        return Ok(_userService.GetRoleMatrix(actor));
    }
}
