using System.Data;
using Fortress.Modules.Module04_PasswordReset;
using Fortress.Modules.Module10_GuestManagement;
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
using Microsoft.Extensions.Configuration;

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
    public string? SystemId { get; set; }
    public bool MustChangePassword { get; set; }
    public int? ApprovedBy { get; set; }
    public DateTime? ApprovedAt { get; set; }
    public string? RejectedReason { get; set; }
    public byte[]? SetupTokenHash { get; set; }
    public DateTime? SetupTokenExpiresAt { get; set; }
    public DateTime? TempPasswordExpiresAt { get; set; }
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
        DateTime? lockedAt = null,
        string? systemId = null,
        bool mustChangePassword = false,
        int? approvedBy = null,
        DateTime? approvedAt = null,
        string? rejectedReason = null,
        byte[]? setupTokenHash = null,
        DateTime? setupTokenExpiresAt = null,
        DateTime? tempPasswordExpiresAt = null)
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
        user.SystemId = systemId;
        user.MustChangePassword = mustChangePassword;
        user.ApprovedBy = approvedBy;
        user.ApprovedAt = approvedAt;
        user.RejectedReason = rejectedReason;
        user.SetupTokenHash = setupTokenHash;
        user.SetupTokenExpiresAt = setupTokenExpiresAt;
        user.TempPasswordExpiresAt = tempPasswordExpiresAt;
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

public record ApproveRegistrationRequest(int RoleId, string? StepUpOtp = null);

public record RejectRegistrationRequest(string? Reason = null);

public record ReplaceSuperUserRequest(
    int? ExistingUserId,
    string? NewFullName,
    string? NewEmail,
    string NewSystemId,
    string NewPassword,
    bool DisablePreviousAccount = true,
    bool MustChangePassword = false);

public record ReplaceSuperUserResponse(
    int PreviousSuperUserId,
    string PreviousStatus,
    int NewSuperUserId,
    string NewSystemId,
    string NewFullName,
    string NewEmail,
    bool SessionsRevoked);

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
    DateTime? LastLoginAt,
    string? SystemId = null,
    bool MustChangePassword = false,
    int? ApprovedBy = null,
    DateTime? ApprovedAt = null,
    string? RejectedReason = null);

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

    User? GetBySystemId(string systemId) =>
        GetAll().FirstOrDefault(u => !string.IsNullOrWhiteSpace(u.SystemId)
            && string.Equals(u.SystemId.Trim(), systemId.Trim(), StringComparison.OrdinalIgnoreCase));

    User? GetSystemSuperUser() =>
        GetAll().FirstOrDefault(u => u.IsSystemAccount);

    void UpdateMustChangePassword(int userId, bool mustChangePassword)
    {
        var user = GetById(userId);
        if (user != null)
        {
            user.MustChangePassword = mustChangePassword;
            Update(user);
        }
    }

    void ApproveUser(int userId, int roleId, int approvedBy)
    {
        var user = GetById(userId);
        if (user == null) return;
        user.RoleId = roleId;
        user.Status = AccountStatus.ApprovedPendingPassword;
        user.ApprovedBy = approvedBy;
        user.ApprovedAt = DateTime.UtcNow;
        user.RejectedReason = null;
        Update(user);
    }

    void SetSetupToken(int userId, byte[] tokenHash, DateTime expiresAtUtc)
    {
        var user = GetById(userId);
        if (user == null) return;
        user.SetupTokenHash = tokenHash;
        user.SetupTokenExpiresAt = expiresAtUtc;
        Update(user);
    }

    User? TryConsumeSetupTokenAndActivate(string emailNormalized, byte[] tokenHash, byte[] passwordHash, byte[] salt, DateTime utcNow)
    {
        var user = GetByEmail(emailNormalized);
        if (user == null
            || user.Status != AccountStatus.ApprovedPendingPassword
            || user.SetupTokenHash == null
            || !user.SetupTokenExpiresAt.HasValue
            || user.SetupTokenExpiresAt.Value <= utcNow
            || !CryptoHelper.ConstantTimeEquals(user.SetupTokenHash, tokenHash))
        {
            return null;
        }

        user.PasswordHash = passwordHash;
        user.Salt = salt;
        user.Status = AccountStatus.Active;
        user.SetupTokenHash = null;
        user.SetupTokenExpiresAt = null;
        user.MustChangePassword = false;
        user.TempPasswordExpiresAt = null;
        user.UpdatedAt = utcNow;
        Update(user);
        return user;
    }

    void UpdateTemporaryPasswordState(int userId, bool mustChangePassword, DateTime? expiresAtUtc)
    {
        UpdateMustChangePassword(userId, mustChangePassword);
        var user = GetById(userId);
        if (user != null) user.TempPasswordExpiresAt = expiresAtUtc;
    }

    void ReplaceSuperUserInMemory(
        int outgoingUserId,
        int? incomingExistingUserId,
        string? incomingFullName,
        string? incomingEmail,
        string newSystemId,
        byte[] newPasswordHash,
        byte[] newSalt,
        string outgoingStatus,
        bool mustChangePassword,
        out int newSuperUserId)
    {
        newSuperUserId = 0;
        var outgoing = GetById(outgoingUserId);
        if (outgoing == null) return;
        outgoing.IsSystemAccount = false;
        outgoing.SystemId = null;
        outgoing.RoleId = (int)UserRole.Member;
        outgoing.Status = outgoingStatus == "Active" ? AccountStatus.Active : AccountStatus.Disabled;
        Update(outgoing);

        if (incomingExistingUserId.HasValue)
        {
            var inc = GetById(incomingExistingUserId.Value)!;
            inc.RoleId = (int)UserRole.SuperUser;
            inc.IsSystemAccount = true;
            inc.SystemId = newSystemId;
            inc.PasswordHash = newPasswordHash;
            inc.Salt = newSalt;
            inc.MustChangePassword = mustChangePassword;
            inc.TempPasswordExpiresAt = null;
            inc.ExpiryDate = null;
            inc.FailedLoginAttempts = 0;
            inc.LockoutExpiresAt = null;
            inc.Status = AccountStatus.Active;
            inc.ApprovedBy = outgoingUserId;
            inc.ApprovedAt = DateTime.UtcNow;
            Update(inc);
            newSuperUserId = inc.UserId;
        }
        else
        {
            string cleanEmail = incomingEmail!.Trim();
            var created = UserFactory.CreateUser(
                (int)UserRole.SuperUser, 0, incomingFullName!.Trim(), cleanEmail, cleanEmail.ToUpperInvariant(),
                newPasswordHash, newSalt, AccountStatus.Active, 0, true, null, DateTime.UtcNow, null, null,
                systemId: newSystemId, mustChangePassword: mustChangePassword, approvedBy: outgoingUserId, approvedAt: DateTime.UtcNow);
            newSuperUserId = Insert(created);
        }
    }

    void RejectUser(int userId, string? reason)
    {
        var user = GetById(userId);
        if (user == null) return;
        user.Status = AccountStatus.Rejected;
        user.RejectedReason = reason;
        Update(user);
    }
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
    IReadOnlyList<UserResponse> GetPendingRegistrations(User actor);
    UserResponse GetUserById(User actor, int targetUserId);
    UserResponse CreateUser(User actor, CreateUserRequest request);
    UserResponse UpdateUser(User actor, int targetUserId, UpdateUserRequest request);
    UserResponse ApproveRegistration(User actor, int targetUserId, int assignedRoleId, string? stepUpOtp = null);
    UserResponse RejectRegistration(User actor, int targetUserId, string? reason);
    UserResponse ActivateUser(User actor, int targetUserId);
    UserResponse DeactivateUser(User actor, int targetUserId);
    ReplaceSuperUserResponse ReplaceSuperUser(User actor, ReplaceSuperUserRequest request, byte[] callerSessionTokenHash, string? successionConnectionString = null);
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

    public User? GetBySystemId(string systemId)
    {
        if (string.IsNullOrWhiteSpace(systemId)) return null;
        const string sql = "SELECT * FROM dbo.Users WHERE UPPER(LTRIM(RTRIM(SystemId))) = @SystemId;";
        var parameters = new[] { new SqlParameter("@SystemId", SqlDbType.NVarChar, 64) { Value = systemId.Trim().ToUpperInvariant() } };
        return ExecuteReaderSingle(sql, MapUser, parameters);
    }

    public User? GetSystemSuperUser()
    {
        const string sql = "SELECT TOP 1 * FROM dbo.Users WHERE IsSystemAccount = 1 ORDER BY UserId ASC;";
        return ExecuteReaderSingle(sql, MapUser);
    }

    public void UpdateMustChangePassword(int userId, bool mustChangePassword)
    {
        const string sql = @"
            UPDATE dbo.Users
            SET MustChangePassword = @MustChangePassword,
                UpdatedAt = SYSUTCDATETIME()
            WHERE UserId = @UserId;";
        var parameters = new[]
        {
            new SqlParameter("@UserId", SqlDbType.Int) { Value = userId },
            new SqlParameter("@MustChangePassword", SqlDbType.Bit) { Value = mustChangePassword }
        };
        ExecuteNonQuery(sql, parameters);
    }

    public void ApproveUser(int userId, int roleId, int approvedBy)
    {
        const string sql = @"
            UPDATE dbo.Users
            SET RoleId = @RoleId,
                Status = 'ApprovedPendingPassword',
                ApprovedBy = @ApprovedBy,
                ApprovedAt = SYSUTCDATETIME(),
                RejectedReason = NULL,
                UpdatedAt = SYSUTCDATETIME()
            WHERE UserId = @UserId AND IsSystemAccount = 0;";
        var parameters = new[]
        {
            new SqlParameter("@UserId", SqlDbType.Int) { Value = userId },
            new SqlParameter("@RoleId", SqlDbType.Int) { Value = roleId },
            new SqlParameter("@ApprovedBy", SqlDbType.Int) { Value = approvedBy }
        };
        ExecuteNonQuery(sql, parameters);
    }

    public void SetSetupToken(int userId, byte[] tokenHash, DateTime expiresAtUtc)
    {
        const string sql = @"
            UPDATE dbo.Users
            SET SetupTokenHash = @TokenHash,
                SetupTokenExpiresAt = @ExpiresAt,
                UpdatedAt = SYSUTCDATETIME()
            WHERE UserId = @UserId;";
        var parameters = new[]
        {
            new SqlParameter("@UserId", SqlDbType.Int) { Value = userId },
            new SqlParameter("@TokenHash", SqlDbType.VarBinary, 32) { Value = tokenHash },
            new SqlParameter("@ExpiresAt", SqlDbType.DateTime2) { Value = expiresAtUtc }
        };
        ExecuteNonQuery(sql, parameters);
    }

    public User? TryConsumeSetupTokenAndActivate(string emailNormalized, byte[] tokenHash, byte[] passwordHash, byte[] salt, DateTime utcNow)
    {
        const string sql = @"
            UPDATE dbo.Users
            SET PasswordHash = @PasswordHash,
                Salt = @Salt,
                Status = 'Active',
                SetupTokenHash = NULL,
                SetupTokenExpiresAt = NULL,
                MustChangePassword = 0,
                TempPasswordExpiresAt = NULL,
                UpdatedAt = @UtcNow
            OUTPUT INSERTED.UserId
            WHERE EmailNormalized = @EmailNormalized
              AND Status = 'ApprovedPendingPassword'
              AND SetupTokenHash = @TokenHash
              AND SetupTokenExpiresAt IS NOT NULL
              AND SetupTokenExpiresAt > @UtcNow;";

        var parameters = new[]
        {
            new SqlParameter("@EmailNormalized", SqlDbType.NVarChar, 254) { Value = emailNormalized.Trim().ToUpperInvariant() },
            new SqlParameter("@TokenHash", SqlDbType.VarBinary, 32) { Value = tokenHash },
            new SqlParameter("@PasswordHash", SqlDbType.VarBinary, 64) { Value = passwordHash },
            new SqlParameter("@Salt", SqlDbType.VarBinary, 32) { Value = salt },
            new SqlParameter("@UtcNow", SqlDbType.DateTime2) { Value = utcNow }
        };

        int activatedId = ExecuteScalar<int>(sql, parameters);
        return activatedId > 0 ? GetById(activatedId) : null;
    }

    public void UpdateTemporaryPasswordState(int userId, bool mustChangePassword, DateTime? expiresAtUtc)
    {
        const string sql = @"
            UPDATE dbo.Users
            SET MustChangePassword = @MustChangePassword,
                TempPasswordExpiresAt = @ExpiresAt,
                UpdatedAt = SYSUTCDATETIME()
            WHERE UserId = @UserId;";
        var parameters = new[]
        {
            new SqlParameter("@UserId", SqlDbType.Int) { Value = userId },
            new SqlParameter("@MustChangePassword", SqlDbType.Bit) { Value = mustChangePassword },
            new SqlParameter("@ExpiresAt", SqlDbType.DateTime2) { Value = (object?)expiresAtUtc ?? DBNull.Value }
        };
        ExecuteNonQuery(sql, parameters);
    }

    public int ReplaceSuperUserWithSqlAudit(
        int outgoingUserId,
        byte[] callerSessionTokenHash,
        int? incomingExistingUserId,
        string? incomingFullName,
        string? incomingEmail,
        string newSystemId,
        byte[] newPasswordHash,
        byte[] newSalt,
        string outgoingStatus,
        bool mustChangePassword,
        ITransactionalAuditLogger? auditWriter,
        string? successionConnectionString = null)
    {
        using var conn = !string.IsNullOrWhiteSpace(successionConnectionString)
            ? new DatabaseConnection(successionConnectionString).CreateAndOpenConnection()
            : Db.CreateAndOpenConnection();
        using var tx = conn.BeginTransaction(IsolationLevel.Serializable);

        try
        {
            int newUserId;
            using (var cmd = new SqlCommand("dbo.sp_ReplaceSuperUser", conn, tx))
            {
                cmd.CommandType = CommandType.StoredProcedure;
                cmd.CommandTimeout = 60;

                cmd.Parameters.Add(new SqlParameter("@OutgoingUserId", SqlDbType.Int) { Value = outgoingUserId });
                cmd.Parameters.Add(new SqlParameter("@CallerSessionTokenHash", SqlDbType.VarBinary, 32) { Value = callerSessionTokenHash });
                cmd.Parameters.Add(new SqlParameter("@IncomingExistingUserId", SqlDbType.Int) { Value = (object?)incomingExistingUserId ?? DBNull.Value });
                cmd.Parameters.Add(new SqlParameter("@IncomingFullName", SqlDbType.NVarChar, 100) { Value = (object?)incomingFullName ?? DBNull.Value });
                cmd.Parameters.Add(new SqlParameter("@IncomingEmail", SqlDbType.NVarChar, 254) { Value = (object?)incomingEmail ?? DBNull.Value });
                cmd.Parameters.Add(new SqlParameter("@NewSystemId", SqlDbType.NVarChar, 64) { Value = newSystemId });
                cmd.Parameters.Add(new SqlParameter("@NewPasswordHash", SqlDbType.VarBinary, 64) { Value = newPasswordHash });
                cmd.Parameters.Add(new SqlParameter("@NewSalt", SqlDbType.VarBinary, 32) { Value = newSalt });
                cmd.Parameters.Add(new SqlParameter("@OutgoingStatus", SqlDbType.NVarChar, 25) { Value = outgoingStatus });
                cmd.Parameters.Add(new SqlParameter("@MustChangePassword", SqlDbType.Bit) { Value = mustChangePassword });

                var outParam = new SqlParameter("@NewSuperUserId", SqlDbType.Int) { Direction = ParameterDirection.Output };
                cmd.Parameters.Add(outParam);

                cmd.ExecuteNonQuery();
                newUserId = Convert.ToInt32(outParam.Value);
            }

            if (auditWriter == null)
                throw new InvalidOperationException("Transactional audit logger is required for Super User replacement.");

            auditWriter.AppendEntriesOnTransaction(conn, tx, new[]
            {
                (
                    (int?)outgoingUserId,
                    "SUPERUSER_REPLACED",
                    (string?)$"OutgoingUserId:{outgoingUserId}|NewUserId:{newUserId}|SystemId:{newSystemId}|OutgoingStatus:{outgoingStatus}",
                    AuditResult.Allowed,
                    (string?)"SystemSuccession",
                    false
                ),
                (
                    (int?)outgoingUserId,
                    "SESSION_REVOKED_SUCCESSION",
                    (string?)$"RevokedSessionsFor:UserId={outgoingUserId},UserId={newUserId}",
                    AuditResult.Allowed,
                    (string?)"SystemSuccession",
                    false
                )
            });

            tx.Commit();
            return newUserId;
        }
        catch
        {
            try { tx.Rollback(); } catch { /* ignore rollback exceptions */ }
            throw;
        }
    }

    public void RejectUser(int userId, string? reason)
    {
        const string sql = @"
            UPDATE dbo.Users
            SET Status = 'Rejected',
                RejectedReason = @Reason,
                UpdatedAt = SYSUTCDATETIME()
            WHERE UserId = @UserId AND IsSystemAccount = 0;";
        var parameters = new[]
        {
            new SqlParameter("@UserId", SqlDbType.Int) { Value = userId },
            new SqlParameter("@Reason", SqlDbType.NVarChar, 255) { Value = (object?)reason ?? DBNull.Value }
        };
        ExecuteNonQuery(sql, parameters);
    }

    public int Insert(User user)
    {
        const string sql = @"
            INSERT INTO dbo.Users
            (
                FullName, Email, EmailNormalized, PasswordHash, Salt, RoleId, Status,
                ExpiryDate, ThreatScore, IsSystemAccount, SystemId, MustChangePassword, TempPasswordExpiresAt, CreatedAt
            )
            VALUES
            (
                @FullName, @Email, @EmailNormalized, @PasswordHash, @Salt, @RoleId, @Status,
                @ExpiryDate, @ThreatScore, @IsSystemAccount, @SystemId, @MustChangePassword, @TempPasswordExpiresAt, SYSUTCDATETIME()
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
            new SqlParameter("@IsSystemAccount", SqlDbType.Bit) { Value = user.IsSystemAccount },
            new SqlParameter("@SystemId", SqlDbType.NVarChar, 64) { Value = string.IsNullOrWhiteSpace(user.SystemId) ? DBNull.Value : user.SystemId.Trim() },
            new SqlParameter("@MustChangePassword", SqlDbType.Bit) { Value = user.MustChangePassword },
            new SqlParameter("@TempPasswordExpiresAt", SqlDbType.DateTime2) { Value = (object?)user.TempPasswordExpiresAt ?? DBNull.Value }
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
        string? systemId = rdr.HasColumn("SystemId") && !rdr.IsDBNull(rdr.GetOrdinal("SystemId"))
            ? rdr.GetString(rdr.GetOrdinal("SystemId")) : null;
        bool mustChangePassword = rdr.HasColumn("MustChangePassword") && !rdr.IsDBNull(rdr.GetOrdinal("MustChangePassword"))
            && rdr.GetBoolean(rdr.GetOrdinal("MustChangePassword"));
        int? approvedBy = rdr.HasColumn("ApprovedBy") && !rdr.IsDBNull(rdr.GetOrdinal("ApprovedBy"))
            ? rdr.GetInt32(rdr.GetOrdinal("ApprovedBy")) : null;
        DateTime? approvedAt = rdr.HasColumn("ApprovedAt") && !rdr.IsDBNull(rdr.GetOrdinal("ApprovedAt"))
            ? DateTime.SpecifyKind(rdr.GetDateTime(rdr.GetOrdinal("ApprovedAt")), DateTimeKind.Utc) : null;
        string? rejectedReason = rdr.HasColumn("RejectedReason") && !rdr.IsDBNull(rdr.GetOrdinal("RejectedReason"))
            ? rdr.GetString(rdr.GetOrdinal("RejectedReason")) : null;
        byte[]? setupTokenHash = rdr.HasColumn("SetupTokenHash") && !rdr.IsDBNull(rdr.GetOrdinal("SetupTokenHash"))
            ? (byte[])rdr["SetupTokenHash"] : null;
        DateTime? setupTokenExpiresAt = rdr.HasColumn("SetupTokenExpiresAt") && !rdr.IsDBNull(rdr.GetOrdinal("SetupTokenExpiresAt"))
            ? DateTime.SpecifyKind(rdr.GetDateTime(rdr.GetOrdinal("SetupTokenExpiresAt")), DateTimeKind.Utc) : null;
        DateTime? tempPasswordExpiresAt = rdr.HasColumn("TempPasswordExpiresAt") && !rdr.IsDBNull(rdr.GetOrdinal("TempPasswordExpiresAt"))
            ? DateTime.SpecifyKind(rdr.GetDateTime(rdr.GetOrdinal("TempPasswordExpiresAt")), DateTimeKind.Utc) : null;

        return UserFactory.CreateUser(
            roleId, userId, fullName, email, emailNormalized, passwordHash, salt,
            status, threatScore, isSystemAccount, expiryDate, createdAt, updatedAt, lastLoginAt,
            failedAttempts, lockoutExpiresAt, lockoutReason, lockedAt,
            systemId, mustChangePassword, approvedBy, approvedAt, rejectedReason,
            setupTokenHash, setupTokenExpiresAt, tempPasswordExpiresAt);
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

        if (request.RoleId == (int)UserRole.SuperUser)
            throw new AccessDeniedException("Only one bootstrap Super User account is allowed.", PermissionCodes.RoleChange, request.Email);

        if (_userRepository.GetByEmail(normalizedEmail) != null)
            throw new FortressException("DUPLICATE_EMAIL: An account with this email already exists.");

        byte[] salt = CryptoHelper.GenerateSalt(32);
        byte[] passwordHash = CryptoHelper.HashPassword(request.Password, salt);
        DateTime tempPwExpires = DateTime.UtcNow.AddHours(24);

        User newUser = UserFactory.CreateUser(
            request.RoleId, 0, request.FullName.Trim(), email, normalizedEmail,
            passwordHash, salt, AccountStatus.Active, 0, false, request.ExpiryDate,
            DateTime.UtcNow, null, null,
            mustChangePassword: true,
            approvedBy: actor.UserId,
            approvedAt: DateTime.UtcNow,
            tempPasswordExpiresAt: tempPwExpires);

        newUser.UserId = _userRepository.Insert(newUser);
        _auditLogger.Log(actor.UserId, "USER_CREATED", $"UserId:{newUser.UserId}|{newUser.Email}|MustChangePw:true", AuditResult.Allowed);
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

        if (!targetUser.IsSystemAccount && request.RoleId == (int)UserRole.SuperUser)
            throw new AccessDeniedException("Cannot promote another account to Super User. Only one protected Super User is allowed.", PermissionCodes.RoleChange, $"User:{targetUserId}");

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

        if (request.RoleId == (int)UserRole.SuperUser && !targetUser.IsSystemAccount)
            throw new AccessDeniedException("Only one bootstrap Super User account is allowed.", PermissionCodes.RoleChange, $"User:{targetUserId}");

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

    public IReadOnlyList<UserResponse> GetPendingRegistrations(User actor)
    {
        if (actor == null) throw new ArgumentNullException(nameof(actor));
        if (!_accessGuard.Check(actor, PermissionCodes.UserManage, "Users:Pending"))
            throw new AccessDeniedException("Super User permission required to review pending registrations.", PermissionCodes.UserManage, "Users:Pending");

        var list = new List<UserResponse>();
        foreach (User u in _userRepository.GetAll())
        {
            if (!u.IsSystemAccount && (u.Status == AccountStatus.PendingApproval
                || u.Status == AccountStatus.ApprovedPendingPassword
                || u.Status == AccountStatus.PendingVerification
                || u.Status == AccountStatus.Rejected))
            {
                list.Add(MapResponse(u, includeSecurityDetails: true));
            }
        }
        return list.OrderByDescending(u => u.CreatedAt).ToList();
    }

    public UserResponse ApproveRegistration(User actor, int targetUserId, int assignedRoleId, string? stepUpOtp = null)
    {
        if (actor == null) throw new ArgumentNullException(nameof(actor));
        if (!_accessGuard.Check(actor, PermissionCodes.UserManage, $"User:{targetUserId}:Approve"))
            throw new AccessDeniedException("Super User permission required to approve registrations.", PermissionCodes.UserManage, $"User:{targetUserId}");

        User target = _userRepository.GetById(targetUserId)
            ?? throw new KeyNotFoundException($"User #{targetUserId} was not found.");

        if (target.IsSystemAccount)
            throw new AccessDeniedException("System Super User does not use registration approval.", PermissionCodes.UserManage, $"User:{targetUserId}");

        if (target.Status == AccountStatus.PendingVerification)
            throw new FortressException("User must verify their email OTP before administrator approval.");

        if (target.Status != AccountStatus.PendingApproval && target.Status != AccountStatus.Rejected)
            throw new FortressException($"User account is already '{target.Status}' and not awaiting approval.");

        if (!Enum.IsDefined(typeof(UserRole), assignedRoleId) || assignedRoleId == (int)UserRole.SuperUser)
            throw new ArgumentException("Assigned role must be Security Admin (2), Vault Manager (3), Member (4), Guest (5), or Auditor (6).");

        bool roleOtpBypassed = false;
        if (!actor.IsSystemAccount)
        {
            if (!_accessGuard.Check(actor, PermissionCodes.RoleChange, $"User:{targetUserId}"))
                throw new AccessDeniedException("ROLE_CHANGE permission required to assign a role.", PermissionCodes.RoleChange, $"User:{targetUserId}");
            if (string.IsNullOrWhiteSpace(stepUpOtp))
                throw new AccessDeniedException("Role assignment requires Step-Up OTP verification.", PermissionCodes.RoleChange, $"User:{targetUserId}");
            _otpService.VerifyOtp(actor.UserId, OtpPurpose.SENSITIVE_ACTION, stepUpOtp);
        }
        else if (string.IsNullOrWhiteSpace(stepUpOtp))
        {
            roleOtpBypassed = true;
        }
        else
        {
            _otpService.VerifyOtp(actor.UserId, OtpPurpose.SENSITIVE_ACTION, stepUpOtp);
        }

        _userRepository.ApproveUser(targetUserId, assignedRoleId, actor.UserId);
        target = _userRepository.GetById(targetUserId) ?? target;

        string roleName = RoleNames.FromRoleId(assignedRoleId);
        _auditLogger.Log(actor.UserId, "ROLE_ASSIGNED", $"UserId:{targetUserId}|Role:{roleName}", AuditResult.Allowed, null, roleOtpBypassed);
        _auditLogger.Log(actor.UserId, "USER_REGISTRATION_APPROVED", $"UserId:{targetUserId}|{target.Email}|Role:{roleName}", AuditResult.Allowed, null, roleOtpBypassed);
        return MapResponse(target, includeSecurityDetails: true);
    }

    public UserResponse RejectRegistration(User actor, int targetUserId, string? reason)
    {
        if (actor == null) throw new ArgumentNullException(nameof(actor));
        if (!_accessGuard.Check(actor, PermissionCodes.UserManage, $"User:{targetUserId}:Reject"))
            throw new AccessDeniedException("Super User permission required to reject registrations.", PermissionCodes.UserManage, $"User:{targetUserId}");

        User target = _userRepository.GetById(targetUserId)
            ?? throw new KeyNotFoundException($"User #{targetUserId} was not found.");

        if (target.IsSystemAccount)
            throw new AccessDeniedException("Protected Super User cannot be rejected.", PermissionCodes.UserManage, $"User:{targetUserId}");

        string resolvedReason = string.IsNullOrWhiteSpace(reason) ? "Registration declined by administrator" : reason.Trim();
        _userRepository.RejectUser(targetUserId, resolvedReason);
        _sessionRevoker.RevokeAllForUser(targetUserId);

        target = _userRepository.GetById(targetUserId) ?? target;
        _auditLogger.Log(actor.UserId, "USER_REGISTRATION_REJECTED", $"UserId:{targetUserId}|{target.Email}|{resolvedReason}", AuditResult.Allowed);
        return MapResponse(target, includeSecurityDetails: true);
    }

    public UserResponse ActivateUser(User actor, int targetUserId)
    {
        if (actor == null) throw new ArgumentNullException(nameof(actor));
        if (!_accessGuard.Check(actor, PermissionCodes.UserManage, $"User:{targetUserId}:Activate"))
            throw new AccessDeniedException("Super User permission required to activate accounts.", PermissionCodes.UserManage, $"User:{targetUserId}");

        User target = _userRepository.GetById(targetUserId)
            ?? throw new KeyNotFoundException($"User #{targetUserId} was not found.");

        if (target.Status is AccountStatus.PendingVerification or AccountStatus.PendingApproval or AccountStatus.ApprovedPendingPassword)
            throw new FortressException("Registrations must finish approval and password setup rather than direct activation.");

        _userRepository.UpdateStatus(targetUserId, AccountStatus.Active.ToString());
        _userRepository.UpdateFailedLoginState(targetUserId, 0, null);

        target = _userRepository.GetById(targetUserId) ?? target;
        _auditLogger.Log(actor.UserId, "USER_ACTIVATED", $"UserId:{targetUserId}|{target.Email}", AuditResult.Allowed);
        return MapResponse(target, includeSecurityDetails: true);
    }

    public UserResponse DeactivateUser(User actor, int targetUserId)
    {
        if (actor == null) throw new ArgumentNullException(nameof(actor));
        if (!_accessGuard.Check(actor, PermissionCodes.UserManage, $"User:{targetUserId}:Deactivate"))
            throw new AccessDeniedException("Super User permission required to deactivate accounts.", PermissionCodes.UserManage, $"User:{targetUserId}");

        User target = _userRepository.GetById(targetUserId)
            ?? throw new KeyNotFoundException($"User #{targetUserId} was not found.");

        if (target.IsSystemAccount)
        {
            _auditLogger.Log(actor.UserId, "USER_DEACTIVATED", $"UserId:{targetUserId}|Protected SuperUser", AuditResult.Denied);
            throw new AccessDeniedException("The protected Super User account cannot be deactivated.", PermissionCodes.UserManage, $"User:{targetUserId}");
        }

        _userRepository.UpdateStatus(targetUserId, AccountStatus.Disabled.ToString());
        _sessionRevoker.RevokeAllForUser(targetUserId);

        target = _userRepository.GetById(targetUserId) ?? target;
        _auditLogger.Log(actor.UserId, "USER_DEACTIVATED", $"UserId:{targetUserId}|{target.Email}", AuditResult.Allowed);
        return MapResponse(target, includeSecurityDetails: true);
    }

    public ReplaceSuperUserResponse ReplaceSuperUser(
        User actor,
        ReplaceSuperUserRequest request,
        byte[] callerSessionTokenHash,
        string? successionConnectionString = null)
    {
        if (actor == null) throw new ArgumentNullException(nameof(actor));
        if (request == null) throw new ArgumentNullException(nameof(request));

        if (!actor.IsSystemAccount || actor.RoleId != (int)UserRole.SuperUser || actor.Status != AccountStatus.Active)
            throw new AccessDeniedException("Only the currently active protected Super User can initiate Super User replacement.", PermissionCodes.RoleChange, "SuperUser:Replace");

        var currentSystemOwner = _userRepository.GetSystemSuperUser();
        if (currentSystemOwner == null || currentSystemOwner.UserId != actor.UserId)
            throw new AccessDeniedException("Authenticated caller is not the active system Super User.", PermissionCodes.RoleChange, "SuperUser:Replace");

        if (callerSessionTokenHash == null || callerSessionTokenHash.Length != 32)
            throw new AccessDeniedException("A valid authenticated Super User session token is required.");

        string cleanSystemId = NormalizeSystemId(request.NewSystemId);
        if (_userRepository.GetBySystemId(cleanSystemId) != null)
            throw new FortressException("System ID is already in use.");

        PasswordCredentialPair newCreds = PasswordResetHelper.CreateSaltedCredentials(request.NewPassword);
        string outgoingStatus = request.DisablePreviousAccount ? AccountStatus.Disabled.ToString() : AccountStatus.Active.ToString();

        User? existingTarget = null;
        string targetFullName;
        string targetEmail;

        if (request.ExistingUserId.HasValue && request.ExistingUserId.Value > 0)
        {
            existingTarget = _userRepository.GetById(request.ExistingUserId.Value)
                ?? throw new KeyNotFoundException($"User #{request.ExistingUserId.Value} was not found.");

            if (existingTarget.UserId == actor.UserId)
                throw new ArgumentException("Select a different user account or create a new individual account for replacement.");

            if (existingTarget.IsSystemAccount || existingTarget.Status != AccountStatus.Active)
                throw new FortressException("Selected existing user must be an active non-system account.");

            targetFullName = existingTarget.FullName;
            targetEmail = existingTarget.Email;
        }
        else
        {
            if (string.IsNullOrWhiteSpace(request.NewFullName))
                throw new ArgumentException("New Super User full name is required.", nameof(request.NewFullName));

            if (string.IsNullOrWhiteSpace(request.NewEmail) || !request.NewEmail.Contains('@') || !request.NewEmail.Contains('.'))
                throw new ArgumentException("A valid individual email address is required for the new Super User.", nameof(request.NewEmail));

            targetFullName = request.NewFullName.Trim();
            targetEmail = request.NewEmail.Trim();
            if (_userRepository.GetByEmail(targetEmail.ToUpperInvariant()) != null)
                throw new FortressException("DUPLICATE_EMAIL: An account with this email already exists.");
        }

        int newSuperUserId;
        if (_userRepository is UserRepository sqlRepo)
        {
            newSuperUserId = sqlRepo.ReplaceSuperUserWithSqlAudit(
                actor.UserId,
                callerSessionTokenHash,
                existingTarget?.UserId,
                existingTarget == null ? targetFullName : null,
                existingTarget == null ? targetEmail : null,
                cleanSystemId,
                newCreds.PasswordHash,
                newCreds.Salt,
                outgoingStatus,
                request.MustChangePassword,
                _auditLogger as ITransactionalAuditLogger,
                successionConnectionString);
        }
        else
        {
            _userRepository.ReplaceSuperUserInMemory(
                actor.UserId,
                existingTarget?.UserId,
                targetFullName,
                targetEmail,
                cleanSystemId,
                newCreds.PasswordHash,
                newCreds.Salt,
                outgoingStatus,
                request.MustChangePassword,
                out newSuperUserId);

            _sessionRevoker.RevokeAllForUser(actor.UserId);
            _sessionRevoker.RevokeAllForUser(newSuperUserId);

            _auditLogger.Log(actor.UserId, "SUPERUSER_REPLACED",
                $"OutgoingUserId:{actor.UserId}|NewUserId:{newSuperUserId}|SystemId:{cleanSystemId}|OutgoingStatus:{outgoingStatus}",
                AuditResult.Allowed, "SystemSuccession");
            _auditLogger.Log(actor.UserId, "SESSION_REVOKED_SUCCESSION",
                $"RevokedSessionsFor:UserId={actor.UserId},UserId={newSuperUserId}",
                AuditResult.Allowed, "SystemSuccession");
        }

        return new ReplaceSuperUserResponse(
            actor.UserId,
            outgoingStatus,
            newSuperUserId,
            cleanSystemId,
            targetFullName,
            targetEmail,
            true);
    }

    private static string NormalizeSystemId(string systemId)
    {
        if (string.IsNullOrWhiteSpace(systemId))
            throw new ArgumentException("System ID is required.", nameof(systemId));

        string trimmed = systemId.Trim();
        if (trimmed.Length < 4 || trimmed.Length > 64)
            throw new ArgumentException("System ID must be between 4 and 64 characters.", nameof(systemId));

        foreach (char c in trimmed)
        {
            if (!(char.IsLetterOrDigit(c) || c == '-' || c == '_'))
                throw new ArgumentException("System ID can only contain letters, digits, hyphens, and underscores.", nameof(systemId));
        }

        return trimmed.ToUpperInvariant();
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
            user.LastLoginAt,
            user.SystemId,
            user.MustChangePassword,
            user.ApprovedBy,
            user.ApprovedAt,
            user.RejectedReason);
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
    private readonly IConfiguration? _configuration;

    public UsersController(
        IUserService userService,
        IUserRepository? userRepository = null,
        DatabaseConnection? db = null,
        IConfiguration? configuration = null)
    {
        _userService = userService;
        _userRepository = userRepository;
        _db = db;
        _configuration = configuration;
    }

    [HttpGet]
    public IActionResult GetUsers()
    {
        var actor = CurrentUser();
        if (actor == null) return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        GuestExpiryManager.ExpireOverdueGuests(_db);
        return Ok(_userService.GetAllUsers(actor));
    }

    [HttpGet("pending")]
    public IActionResult GetPendingUsers()
    {
        var actor = CurrentUser();
        if (actor == null) return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        return Ok(_userService.GetPendingRegistrations(actor));
    }

    [HttpGet("{userId:int}")]
    public IActionResult GetUserById(int userId)
    {
        var actor = CurrentUser();
        if (actor == null) return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        GuestExpiryManager.ExpireOverdueGuests(_db);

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
                u.SystemId,
                u.MustChangePassword,
                u.ApprovedBy,
                u.ApprovedAt,
                u.RejectedReason,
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

    [HttpPost("{userId:int}/approve")]
    public IActionResult ApproveRegistration(int userId, [FromBody] ApproveRegistrationRequest req)
    {
        var actor = CurrentUser();
        if (actor == null) return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        try { return Ok(_userService.ApproveRegistration(actor, userId, req.RoleId, req.StepUpOtp)); }
        catch (KeyNotFoundException ex) { return NotFound(new ApiErrorResponse(404, "NOT_FOUND", ex.Message)); }
    }

    [HttpPost("{userId:int}/reject")]
    public IActionResult RejectRegistration(int userId, [FromBody] RejectRegistrationRequest? req)
    {
        var actor = CurrentUser();
        if (actor == null) return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        try { return Ok(_userService.RejectRegistration(actor, userId, req?.Reason)); }
        catch (KeyNotFoundException ex) { return NotFound(new ApiErrorResponse(404, "NOT_FOUND", ex.Message)); }
    }

    [HttpPost("{userId:int}/activate")]
    public IActionResult ActivateUser(int userId)
    {
        var actor = CurrentUser();
        if (actor == null) return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        try { return Ok(_userService.ActivateUser(actor, userId)); }
        catch (KeyNotFoundException ex) { return NotFound(new ApiErrorResponse(404, "NOT_FOUND", ex.Message)); }
    }

    [HttpPost("{userId:int}/deactivate")]
    public IActionResult DeactivateUser(int userId)
    {
        var actor = CurrentUser();
        if (actor == null) return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        try { return Ok(_userService.DeactivateUser(actor, userId)); }
        catch (KeyNotFoundException ex) { return NotFound(new ApiErrorResponse(404, "NOT_FOUND", ex.Message)); }
    }

    [HttpPost("replace-superuser")]
    public IActionResult ReplaceSuperUser([FromBody] ReplaceSuperUserRequest req)
    {
        var actor = CurrentUser();
        if (actor == null) return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        string? authHeader = HttpContext.Request.Headers.Authorization.FirstOrDefault();
        if (string.IsNullOrWhiteSpace(authHeader) || !authHeader.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
            return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Valid session token is required."));

        string rawToken = authHeader["Bearer ".Length..].Trim();
        byte[] sessionTokenHash = CryptoHelper.ComputeSha256(rawToken);
        string? successionConnStr = _configuration?.GetConnectionString("SuccessionConnection");

        try
        {
            return Ok(_userService.ReplaceSuperUser(actor, req, sessionTokenHash, successionConnStr));
        }
        catch (KeyNotFoundException ex) { return NotFound(new ApiErrorResponse(404, "NOT_FOUND", ex.Message)); }
        catch (FortressException ex) when (ex.Message.StartsWith("DUPLICATE_EMAIL:", StringComparison.Ordinal))
        {
            return Conflict(new ApiErrorResponse(409, "CONFLICT", "An account with this email already exists."));
        }
    }

    private User? CurrentUser() => HttpContext.Items[SecurityDefaults.CurrentUserItemKey] as User;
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
