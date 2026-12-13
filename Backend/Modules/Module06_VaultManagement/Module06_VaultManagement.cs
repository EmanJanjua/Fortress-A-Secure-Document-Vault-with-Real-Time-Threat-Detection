using System.Data;
using Fortress.Modules.Module01_UserRoleManagement;
using Fortress.Modules.Module05_AccessControl;
using Fortress.Modules.Module07_FileManagement;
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

namespace Fortress.Modules.Module06_VaultManagement;

// ==================== 1. DOMAIN MODELS ====================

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

// ==================== 2. REQUEST DTOs ====================

public record CreateVaultRequest(string Name, string? Description, string Classification);

public record UpdateVaultRequest(string Name, string? Description, string Classification, bool IsActive);

public record GrantVaultAccessRequest(int UserId, bool CanView, bool CanDownload, bool CanUpload, bool CanShare, DateTime? ExpiresAt);

// ==================== 3. INTERFACES ====================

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

public interface IVaultService
{
    Vault CreateVault(User user, string name, string description, VaultClassification classification);
    IReadOnlyList<Vault> GetAccessibleVaults(User user);
    Vault GetVaultById(User user, int vaultId);
    Vault UpdateVault(User user, int vaultId, string name, string description, VaultClassification classification, bool isActive);
    IReadOnlyList<VaultFile> GetVaultFiles(User user, int vaultId, string? stepUpOtp = null, ITopSecretSession? activeSession = null);
    IReadOnlyList<VaultAccess> GetAccessList(User actor, int vaultId);
    void GrantAccess(User owner, int vaultId, int targetUserId, bool canView, bool canDownload, bool canUpload, bool canShare, DateTime? expiresAt = null);
    void RevokeAccess(User owner, int vaultId, int targetUserId);
}

// ==================== 4. ADO.NET REPOSITORY ====================

/// <summary>
/// ADO.NET repository for dbo.Vaults, dbo.VaultAccess, and dbo.sp_CreateVault.
/// </summary>
public class VaultRepository : BaseRepository, IVaultRepository
{
    public VaultRepository(DatabaseConnection db) : base(db) { }

    public Vault? GetById(int vaultId)
    {
        const string sql = "SELECT * FROM dbo.Vaults WHERE VaultId = @VaultId;";
        return ExecuteReaderSingle(sql, MapVault, new[] { new SqlParameter("@VaultId", SqlDbType.Int) { Value = vaultId } });
    }

    public IReadOnlyList<Vault> GetAllVaults() =>
        ExecuteReader("SELECT * FROM dbo.Vaults ORDER BY CreatedAt DESC;", MapVault);

    public IReadOnlyList<Vault> GetVaultsByOwner(int ownerId)
    {
        const string sql = "SELECT * FROM dbo.Vaults WHERE OwnerId = @OwnerId AND IsActive = 1 ORDER BY CreatedAt DESC;";
        return ExecuteReader(sql, MapVault, new[] { new SqlParameter("@OwnerId", SqlDbType.Int) { Value = ownerId } });
    }

    public IReadOnlyList<Vault> GetAccessibleVaults(int userId)
    {
        const string sql = @"
            SELECT DISTINCT V.*
            FROM dbo.Vaults V
            LEFT JOIN dbo.VaultAccess VA ON V.VaultId = VA.VaultId
            WHERE V.IsActive = 1
              AND (V.OwnerId = @UserId OR (VA.UserId = @UserId AND VA.CanView = 1 AND (VA.ExpiresAt IS NULL OR VA.ExpiresAt > SYSUTCDATETIME())))
            ORDER BY V.CreatedAt DESC;";

        return ExecuteReader(sql, MapVault, new[] { new SqlParameter("@UserId", SqlDbType.Int) { Value = userId } });
    }

    public int CreateVault(Vault vault)
    {
        var outParam = new SqlParameter("@NewVaultId", SqlDbType.Int) { Direction = ParameterDirection.Output };
        var parameters = new[]
        {
            new SqlParameter("@Name", SqlDbType.NVarChar, 100) { Value = vault.Name },
            new SqlParameter("@Description", SqlDbType.NVarChar, 500) { Value = (object?)vault.Description ?? DBNull.Value },
            new SqlParameter("@Classification", SqlDbType.NVarChar, 20) { Value = vault.Classification.ToString() },
            new SqlParameter("@OwnerId", SqlDbType.Int) { Value = vault.OwnerId },
            outParam
        };

        ExecuteNonQuery("dbo.sp_CreateVault", parameters, CommandType.StoredProcedure);
        vault.VaultId = (int)outParam.Value;
        return vault.VaultId;
    }

    public void UpdateVault(Vault vault)
    {
        const string sql = @"
            UPDATE dbo.Vaults
            SET Name = @Name,
                Description = @Description,
                Classification = @Classification,
                IsActive = @IsActive,
                UpdatedAt = SYSUTCDATETIME()
            WHERE VaultId = @VaultId;";

        var parameters = new[]
        {
            new SqlParameter("@VaultId", SqlDbType.Int) { Value = vault.VaultId },
            new SqlParameter("@Name", SqlDbType.NVarChar, 100) { Value = vault.Name },
            new SqlParameter("@Description", SqlDbType.NVarChar, 500) { Value = (object?)vault.Description ?? DBNull.Value },
            new SqlParameter("@Classification", SqlDbType.NVarChar, 20) { Value = vault.Classification.ToString() },
            new SqlParameter("@IsActive", SqlDbType.Bit) { Value = vault.IsActive }
        };

        ExecuteNonQuery(sql, parameters);
    }

    public VaultAccess? GetAccess(int vaultId, int userId)
    {
        const string sql = "SELECT * FROM dbo.VaultAccess WHERE VaultId = @VaultId AND UserId = @UserId;";
        var parameters = new[]
        {
            new SqlParameter("@VaultId", SqlDbType.Int) { Value = vaultId },
            new SqlParameter("@UserId", SqlDbType.Int) { Value = userId }
        };
        return ExecuteReaderSingle(sql, MapVaultAccess, parameters);
    }

    public IReadOnlyList<VaultAccess> GetAccessList(int vaultId)
    {
        const string sql = "SELECT * FROM dbo.VaultAccess WHERE VaultId = @VaultId ORDER BY GrantedAt ASC;";
        return ExecuteReader(sql, MapVaultAccess, new[] { new SqlParameter("@VaultId", SqlDbType.Int) { Value = vaultId } });
    }

    public void SetAccess(VaultAccess access)
    {
        const string sql = @"
            MERGE dbo.VaultAccess AS target
            USING (SELECT @VaultId AS VaultId, @UserId AS UserId) AS source
            ON (target.VaultId = source.VaultId AND target.UserId = source.UserId)
            WHEN MATCHED THEN
                UPDATE SET CanView = @CanView, CanDownload = @CanDownload, CanUpload = @CanUpload, CanShare = @CanShare, GrantedBy = @GrantedBy, ExpiresAt = @ExpiresAt
            WHEN NOT MATCHED THEN
                INSERT (VaultId, UserId, CanView, CanDownload, CanUpload, CanShare, GrantedAt, GrantedBy, ExpiresAt)
                VALUES (@VaultId, @UserId, @CanView, @CanDownload, @CanUpload, @CanShare, SYSUTCDATETIME(), @GrantedBy, @ExpiresAt);";

        var parameters = new[]
        {
            new SqlParameter("@VaultId", SqlDbType.Int) { Value = access.VaultId },
            new SqlParameter("@UserId", SqlDbType.Int) { Value = access.UserId },
            new SqlParameter("@CanView", SqlDbType.Bit) { Value = access.CanView },
            new SqlParameter("@CanDownload", SqlDbType.Bit) { Value = access.CanDownload },
            new SqlParameter("@CanUpload", SqlDbType.Bit) { Value = access.CanUpload },
            new SqlParameter("@CanShare", SqlDbType.Bit) { Value = access.CanShare },
            new SqlParameter("@GrantedBy", SqlDbType.Int) { Value = access.GrantedBy },
            new SqlParameter("@ExpiresAt", SqlDbType.DateTime2) { Value = (object?)access.ExpiresAt ?? DBNull.Value }
        };

        ExecuteNonQuery(sql, parameters);
    }

    public void RemoveAccess(int vaultId, int userId)
    {
        const string sql = "DELETE FROM dbo.VaultAccess WHERE VaultId = @VaultId AND UserId = @UserId;";
        var parameters = new[]
        {
            new SqlParameter("@VaultId", SqlDbType.Int) { Value = vaultId },
            new SqlParameter("@UserId", SqlDbType.Int) { Value = userId }
        };
        ExecuteNonQuery(sql, parameters);
    }

    private static Vault MapVault(SqlDataReader rdr)
    {
        string classStr = rdr.GetString(rdr.GetOrdinal("Classification"));
        Enum.TryParse<VaultClassification>(classStr.Replace(" ", ""), out var classification);

        return new Vault
        {
            VaultId = rdr.GetInt32(rdr.GetOrdinal("VaultId")),
            Name = rdr.GetString(rdr.GetOrdinal("Name")),
            Description = rdr.IsDBNull(rdr.GetOrdinal("Description")) ? "" : rdr.GetString(rdr.GetOrdinal("Description")),
            Classification = classification,
            OwnerId = rdr.GetInt32(rdr.GetOrdinal("OwnerId")),
            IsActive = rdr.GetBoolean(rdr.GetOrdinal("IsActive")),
            CreatedAt = DateTime.SpecifyKind(rdr.GetDateTime(rdr.GetOrdinal("CreatedAt")), DateTimeKind.Utc),
            UpdatedAt = rdr.IsDBNull(rdr.GetOrdinal("UpdatedAt")) ? null : DateTime.SpecifyKind(rdr.GetDateTime(rdr.GetOrdinal("UpdatedAt")), DateTimeKind.Utc)
        };
    }

    private static VaultAccess MapVaultAccess(SqlDataReader rdr) => new()
    {
        VaultId = rdr.GetInt32(rdr.GetOrdinal("VaultId")),
        UserId = rdr.GetInt32(rdr.GetOrdinal("UserId")),
        CanView = rdr.GetBoolean(rdr.GetOrdinal("CanView")),
        CanDownload = rdr.GetBoolean(rdr.GetOrdinal("CanDownload")),
        CanUpload = rdr.GetBoolean(rdr.GetOrdinal("CanUpload")),
        CanShare = rdr.GetBoolean(rdr.GetOrdinal("CanShare")),
        GrantedAt = DateTime.SpecifyKind(rdr.GetDateTime(rdr.GetOrdinal("GrantedAt")), DateTimeKind.Utc),
        GrantedBy = rdr.GetInt32(rdr.GetOrdinal("GrantedBy")),
        ExpiresAt = rdr.HasColumn("ExpiresAt") && !rdr.IsDBNull(rdr.GetOrdinal("ExpiresAt"))
            ? DateTime.SpecifyKind(rdr.GetDateTime(rdr.GetOrdinal("ExpiresAt")), DateTimeKind.Utc)
            : null
    };
}

// ==================== 5. BUSINESS SERVICE ====================

/// <summary>
/// Business service managing Vault CRUD, classification validation, and per-user VaultAccess ACLs.
/// </summary>
public class VaultService : IVaultService
{
    private readonly IVaultRepository _vaultRepository;
    private readonly IFileRepository _fileRepository;
    private readonly IAccessGuard _accessGuard;
    private readonly IAuditLogger _auditLogger;
    private readonly IOtpService _otpService;

    public VaultService(
        IVaultRepository vaultRepository,
        IFileRepository fileRepository,
        IAccessGuard accessGuard,
        IAuditLogger auditLogger,
        IOtpService otpService)
    {
        _vaultRepository = vaultRepository ?? throw new ArgumentNullException(nameof(vaultRepository));
        _fileRepository = fileRepository ?? throw new ArgumentNullException(nameof(fileRepository));
        _accessGuard = accessGuard ?? throw new ArgumentNullException(nameof(accessGuard));
        _auditLogger = auditLogger ?? throw new ArgumentNullException(nameof(auditLogger));
        _otpService = otpService ?? throw new ArgumentNullException(nameof(otpService));
    }

    public Vault CreateVault(User user, string name, string description, VaultClassification classification)
    {
        if (user == null) throw new ArgumentNullException(nameof(user));
        if (string.IsNullOrWhiteSpace(name)) throw new ArgumentException("Vault name cannot be empty.", nameof(name));

        if (!_accessGuard.Check(user, PermissionCodes.VaultCreate, name))
            throw new AccessDeniedException("You do not have permission to create vaults.", PermissionCodes.VaultCreate, name);

        var vault = new Vault
        {
            Name = name.Trim(),
            Description = description.Trim(),
            Classification = classification,
            OwnerId = user.UserId,
            IsActive = true,
            CreatedAt = DateTime.UtcNow
        };

        vault.VaultId = _vaultRepository.CreateVault(vault);
        _auditLogger.Log(user.UserId, "VAULT_CREATE", $"VaultId:{vault.VaultId}|Name:{vault.Name}", AuditResult.Allowed);
        return vault;
    }

    public IReadOnlyList<Vault> GetAccessibleVaults(User user)
    {
        if (user == null) throw new ArgumentNullException(nameof(user));
        return user.IsSystemAccount ? _vaultRepository.GetAllVaults() : _vaultRepository.GetAccessibleVaults(user.UserId);
    }

    public Vault GetVaultById(User user, int vaultId)
    {
        if (user == null) throw new ArgumentNullException(nameof(user));
        var vault = _vaultRepository.GetById(vaultId) ?? throw new FortressException("Vault not found.");

        if (!user.IsSystemAccount && vault.OwnerId != user.UserId)
        {
            var access = _vaultRepository.GetAccess(vaultId, user.UserId);
            if (access == null || !access.CanView || (access.ExpiresAt.HasValue && access.ExpiresAt.Value <= DateTime.UtcNow))
                throw new AccessDeniedException("You do not have view access to this vault.", "VAULT_VIEW", $"VaultId:{vaultId}");
        }

        return vault;
    }

    public Vault UpdateVault(User user, int vaultId, string name, string description, VaultClassification classification, bool isActive)
    {
        if (user == null) throw new ArgumentNullException(nameof(user));
        if (string.IsNullOrWhiteSpace(name)) throw new ArgumentException("Vault name cannot be empty.", nameof(name));

        var vault = RequireOwnerOrAdmin(user, vaultId, "Only the vault owner or Super User can update vault settings.");
        if (!_accessGuard.Check(user, PermissionCodes.VaultUpdate, $"VaultId:{vaultId}"))
            throw new AccessDeniedException("Permission denied to update vault.", PermissionCodes.VaultUpdate, $"VaultId:{vaultId}");

        vault.Name = name.Trim();
        vault.Description = description.Trim();
        vault.Classification = classification;
        vault.IsActive = isActive;
        vault.UpdatedAt = DateTime.UtcNow;

        _vaultRepository.UpdateVault(vault);
        bool isOverride = user.IsSystemAccount && vault.OwnerId != user.UserId;
        _auditLogger.Log(user.UserId, "VAULT_UPDATE", $"VaultId:{vaultId}|Classification:{classification}", AuditResult.Allowed, null, isOverride);
        return vault;
    }

    public IReadOnlyList<VaultFile> GetVaultFiles(User user, int vaultId, string? stepUpOtp = null, ITopSecretSession? activeSession = null)
    {
        if (user == null) throw new ArgumentNullException(nameof(user));

        var vault = _vaultRepository.GetById(vaultId);
        if (vault == null || !vault.IsActive)
            throw new FortressException("Vault not found or is inactive.");

        bool isOtpVerified = activeSession != null && activeSession.HasValidTopSecretStepUp(vaultId);
        if (vault.Classification == VaultClassification.TopSecret && !user.IsSystemAccount && !isOtpVerified)
        {
            if (string.IsNullOrWhiteSpace(stepUpOtp))
                throw new AccessDeniedException("Top Secret vaults require fresh OTP verification to view files.", "VAULT_VIEW", $"VaultId:{vaultId}");

            isOtpVerified = _otpService.VerifyOtp(user.UserId, OtpPurpose.SENSITIVE_ACTION, stepUpOtp);
        }

        var ctx = new VaultAccessContext { VaultId = vaultId, RequestedAction = "VIEW", IsOtpVerifiedForTopSecret = isOtpVerified };
        if (!_accessGuard.Check(user, PermissionCodes.FileView, $"VaultId:{vaultId}", ctx))
            throw new AccessDeniedException("Access denied to view files in this vault.", PermissionCodes.FileView, $"VaultId:{vaultId}");

        return _fileRepository.GetFilesByVault(vaultId);
    }

    public IReadOnlyList<VaultAccess> GetAccessList(User actor, int vaultId)
    {
        RequireOwnerOrAdmin(actor, vaultId, "Only the vault owner or Super User can inspect vault permissions.");
        return _vaultRepository.GetAccessList(vaultId);
    }

    public void GrantAccess(User owner, int vaultId, int targetUserId, bool canView, bool canDownload, bool canUpload, bool canShare, DateTime? expiresAt = null)
    {
        var vault = RequireOwnerOrAdmin(owner, vaultId, "Only the vault owner or Super User can assign vault permissions.");

        _vaultRepository.SetAccess(new VaultAccess
        {
            VaultId = vaultId,
            UserId = targetUserId,
            CanView = canView,
            CanDownload = canDownload,
            CanUpload = canUpload,
            CanShare = canShare,
            GrantedAt = DateTime.UtcNow,
            GrantedBy = owner.UserId,
            ExpiresAt = expiresAt
        });

        bool isOverride = owner.IsSystemAccount && vault.OwnerId != owner.UserId;
        _auditLogger.Log(owner.UserId, "VAULT_PERMISSION_GRANT", $"Vault:{vaultId}|TargetUser:{targetUserId}", AuditResult.Allowed, null, isOverride);
    }

    public void RevokeAccess(User owner, int vaultId, int targetUserId)
    {
        var vault = RequireOwnerOrAdmin(owner, vaultId, "Only the vault owner or Super User can revoke vault permissions.");
        _vaultRepository.RemoveAccess(vaultId, targetUserId);
        bool isOverride = owner.IsSystemAccount && vault.OwnerId != owner.UserId;
        _auditLogger.Log(owner.UserId, "VAULT_PERMISSION_REVOKE", $"Vault:{vaultId}|TargetUser:{targetUserId}", AuditResult.Allowed, null, isOverride);
    }

    private Vault RequireOwnerOrAdmin(User actor, int vaultId, string deniedMessage)
    {
        if (actor == null) throw new ArgumentNullException(nameof(actor));
        var vault = _vaultRepository.GetById(vaultId) ?? throw new FortressException("Vault not found.");
        if (vault.OwnerId != actor.UserId && !actor.IsSystemAccount)
        {
            _auditLogger.Log(actor.UserId, "VAULT_OWNERSHIP_CHECK", $"VaultId:{vaultId}", AuditResult.Denied, deniedMessage);
            throw new AccessDeniedException(deniedMessage);
        }
        return vault;
    }
}

// ==================== 6. WEB API CONTROLLER ====================

[ApiController]
[RequireAuth]
[Route("api/[controller]")]
public class VaultsController : ControllerBase
{
    private readonly IVaultService _vaultService;
    private readonly IVaultRepository _vaultRepository;
    private readonly IUserRepository? _userRepository;
    private readonly IFileRepository? _fileRepository;

    public VaultsController(
        IVaultService vaultService,
        IVaultRepository vaultRepository,
        IUserRepository? userRepository = null,
        IFileRepository? fileRepository = null)
    {
        _vaultService = vaultService;
        _vaultRepository = vaultRepository;
        _userRepository = userRepository;
        _fileRepository = fileRepository;
    }

    [HttpGet]
    public IActionResult GetVaults()
    {
        var user = CurrentUser();
        if (user == null) return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        var result = new List<object>();
        foreach (Vault v in _vaultService.GetAccessibleVaults(user))
            result.Add(MapVaultDto(v, user));
        return Ok(result);
    }

    [HttpGet("{vaultId:int}")]
    public IActionResult GetVaultById(int vaultId)
    {
        var user = CurrentUser();
        if (user == null) return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));
        return Ok(MapVaultDto(_vaultService.GetVaultById(user, vaultId), user));
    }

    [HttpPost]
    public IActionResult CreateVault([FromBody] CreateVaultRequest req)
    {
        var user = CurrentUser();
        if (user == null) return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        var classification = ParseClassification(req.Classification);
        var created = _vaultService.CreateVault(user, req.Name, req.Description ?? "", classification);
        return StatusCode(StatusCodes.Status201Created, MapVaultDto(created, user));
    }

    [HttpPut("{vaultId:int}")]
    public IActionResult UpdateVault(int vaultId, [FromBody] UpdateVaultRequest req)
    {
        var user = CurrentUser();
        if (user == null) return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        var classification = ParseClassification(req.Classification);
        var updated = _vaultService.UpdateVault(user, vaultId, req.Name, req.Description ?? "", classification, req.IsActive);
        return Ok(MapVaultDto(updated, user));
    }

    [HttpGet("{vaultId:int}/access")]
    public IActionResult GetVaultAccess(int vaultId)
    {
        var user = CurrentUser();
        if (user == null) return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        var grants = _vaultService.GetAccessList(user, vaultId);
        var shaped = new List<object>();

        foreach (VaultAccess grant in grants)
        {
            var target = _userRepository?.GetById(grant.UserId);
            var granter = _userRepository?.GetById(grant.GrantedBy);
            shaped.Add(new
            {
                grant.VaultId,
                grant.UserId,
                userName = target?.FullName ?? $"User #{grant.UserId}",
                userEmail = target?.Email ?? "",
                roleName = target != null ? RoleNames.FromRoleId(target.RoleId) : "Member",
                grant.CanView,
                grant.CanDownload,
                grant.CanUpload,
                grant.CanShare,
                grant.GrantedAt,
                grant.GrantedBy,
                grantedByName = granter?.FullName ?? $"User #{grant.GrantedBy}",
                grant.ExpiresAt
            });
        }

        return Ok(shaped);
    }

    [HttpPost("{vaultId:int}/access")]
    public IActionResult GrantVaultAccess(int vaultId, [FromBody] GrantVaultAccessRequest req)
    {
        var user = CurrentUser();
        if (user == null) return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        _vaultService.GrantAccess(user, vaultId, req.UserId, req.CanView, req.CanDownload, req.CanUpload, req.CanShare, req.ExpiresAt);
        return Ok(new { granted = true, vaultId, userId = req.UserId });
    }

    [HttpDelete("{vaultId:int}/access/{targetUserId:int}")]
    public IActionResult RevokeVaultAccess(int vaultId, int targetUserId)
    {
        var user = CurrentUser();
        if (user == null) return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        _vaultService.RevokeAccess(user, vaultId, targetUserId);
        return Ok(new { revoked = true, vaultId, userId = targetUserId });
    }

    private User? CurrentUser() => HttpContext.Items[SecurityDefaults.CurrentUserItemKey] as User;

    private static VaultClassification ParseClassification(string? raw)
    {
        if (!Enum.TryParse<VaultClassification>(raw?.Replace(" ", ""), true, out var classification))
            throw new ArgumentException("Classification must be Normal, Confidential, or TopSecret.");
        return classification;
    }

    private object MapVaultDto(Vault v, User user)
    {
        bool full = user.IsSystemAccount || v.OwnerId == user.UserId;
        var access = full ? null : _vaultRepository.GetAccess(v.VaultId, user.UserId);
        var owner = _userRepository?.GetById(v.OwnerId);
        var files = _fileRepository?.GetFilesByVault(v.VaultId);

        int fileCount = files?.Count ?? 0;
        long totalSizeBytes = 0;
        if (files != null)
        {
            foreach (VaultFile f in files)
                totalSizeBytes += f.SizeBytes;
        }

        return new
        {
            v.VaultId,
            v.Name,
            v.Description,
            classification = v.Classification.ToString(),
            v.OwnerId,
            ownerName = owner?.FullName ?? $"User #{v.OwnerId}",
            fileCount,
            totalSizeBytes,
            v.IsActive,
            v.CreatedAt,
            v.UpdatedAt,
            myAccess = new
            {
                canView = full || (access?.CanView ?? false),
                canDownload = full || (access?.CanDownload ?? false),
                canUpload = full || (access?.CanUpload ?? false),
                canShare = full || (access?.CanShare ?? false)
            }
        };
    }
}
