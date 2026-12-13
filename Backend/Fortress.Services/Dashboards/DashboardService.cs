using Fortress.Modules.Module06_VaultManagement;
using Fortress.Shared.Contracts;
using Fortress.Shared.Models;
using Fortress.Modules.Module01_UserRoleManagement;
using Fortress.Shared.Enums;
using Fortress.Core.Interfaces;
using Fortress.Core.Models.Domain;
using Fortress.Shared.Database;
using Microsoft.Data.SqlClient;

namespace Fortress.Services.Dashboards;

/// <summary>
/// Aggregates role-scoped dashboard KPIs and summaries using parameterized ADO.NET queries.
/// </summary>
public class DashboardService
{
    private readonly DatabaseConnection _db;
    private readonly IUserRepository _userRepository;
    private readonly IVaultRepository _vaultRepository;
    private readonly IAuditRepository _auditRepository;
    private readonly IShareRepository _shareRepository;
    private readonly INotificationRepository _notificationRepository;

    public DashboardService(
        DatabaseConnection db,
        IUserRepository userRepository,
        IVaultRepository vaultRepository,
        IAuditRepository auditRepository,
        IShareRepository shareRepository,
        INotificationRepository notificationRepository)
    {
        _db = db ?? throw new ArgumentNullException(nameof(db));
        _userRepository = userRepository;
        _vaultRepository = vaultRepository;
        _auditRepository = auditRepository;
        _shareRepository = shareRepository;
        _notificationRepository = notificationRepository;
    }

    public object GetOverviewForUser(User user)
    {
        ExpireOverdueGuests();
        var allUsers = _userRepository.GetAll();
        var userPermissions = _userRepository.GetUserPermissions(user.UserId);
        bool isSecOrAudit = user.IsSystemAccount
            || user.RoleId == (int)UserRole.SecurityAdmin
            || user.RoleId == (int)UserRole.Auditor;

        var accessibleVaults = user.RoleId == (int)UserRole.Auditor
            ? Array.Empty<Vault>()
            : _vaultRepository.GetAccessibleVaults(user.UserId);

        int totalVaultsCount = ExecuteCount("SELECT COUNT(*) FROM dbo.Vaults WHERE IsActive = 1;");
        int totalFilesCount = isSecOrAudit
            ? ExecuteCount("SELECT COUNT(*) FROM dbo.Files WHERE Status = 'Active';")
            : CountAccessibleFiles(accessibleVaults);
        int threatEvents24h = ExecuteCount("SELECT COUNT(*) FROM dbo.ThreatEvents WHERE CreatedAt >= DATEADD(HOUR, -24, SYSUTCDATETIME());");
        int auditEntriesCount = ExecuteCount("SELECT COUNT(*) FROM dbo.AuditLog;");
        int pendingNotificationsCount = ExecuteCount("SELECT COUNT(*) FROM dbo.EmailNotifications WHERE Status = 'Pending';");
        var activeLinks = _shareRepository.GetActiveLinks();
        int activeShareLinksCount = (user.IsSystemAccount || user.RoleId == (int)UserRole.VaultManager || isSecOrAudit)
            ? activeLinks.Count
            : activeLinks.Count(l => l.CreatedBy == user.UserId);

        var recentLogs = isSecOrAudit
            ? _auditRepository.GetRecent(8)
            : Array.Empty<AuditEntry>();

        var recentThreats = isSecOrAudit
            ? GetRecentThreatEvents(6)
            : Array.Empty<ThreatEvent>();

        var notifications = isSecOrAudit
            ? _notificationRepository.GetAllRecent(5)
            : _notificationRepository.GetByUserId(user.UserId, 5);

        return new
        {
            user = new
            {
                user.UserId,
                user.FullName,
                user.Email,
                user.RoleId,
                roleName = ((UserRole)user.RoleId) switch
                {
                    UserRole.SuperUser => "Super User",
                    UserRole.SecurityAdmin => "Security Admin",
                    UserRole.VaultManager => "Vault Manager",
                    UserRole.Member => "Member",
                    UserRole.Guest => "Guest",
                    UserRole.Auditor => "Auditor",
                    _ => "Member"
                },
                status = user.Status.ToString(),
                user.ExpiryDate,
                user.ThreatScore,
                user.IsSystemAccount,
                user.LastLoginAt,
                permissions = userPermissions
            },
            allowedMenus = user.GetAllowedMenus(),
            stats = new
            {
                totalUsers = isSecOrAudit ? allUsers.Count : 0,
                lockedUsers = isSecOrAudit ? allUsers.Count(u => u.Status == AccountStatus.Locked) : 0,
                accessibleVaultsCount = accessibleVaults.Count,
                totalVaultsCount,
                totalFilesCount,
                activeShareLinksCount,
                threatEvents24h,
                auditEntriesCount,
                pendingNotificationsCount
            },
            accessibleVaults = accessibleVaults.Select(v => new
            {
                v.VaultId,
                v.Name,
                v.Description,
                classification = v.Classification.ToString(), // Canonical "TopSecret"
                v.OwnerId,
                v.IsActive,
                v.CreatedAt
            }),
            threatUsers = isSecOrAudit
                ? allUsers.Where(u => !u.IsSystemAccount).Select(u => new
                {
                    u.UserId,
                    u.FullName,
                    u.Email,
                    u.RoleId,
                    status = u.Status.ToString(),
                    u.ThreatScore,
                    u.FailedLoginAttempts,
                    u.LockoutExpiresAt
                })
                : Enumerable.Empty<object>(),
            recentLogs = recentLogs.Select(l => new
            {
                l.LogId,
                l.Timestamp,
                l.UserId,
                l.Action,
                l.Resource,
                result = l.Result.ToString(),
                l.IpOrDevice,
                l.IsOverride,
                entryHash = Convert.ToHexString(l.EntryHash)
            }),
            recentThreats,
            notifications
        };
    }

    private void ExpireOverdueGuests()
    {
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
        catch { }
    }

    private int CountAccessibleFiles(IReadOnlyList<Vault> accessibleVaults)
    {
        if (accessibleVaults.Count == 0)
            return 0;

        string idList = string.Join(",", accessibleVaults.Select(v => v.VaultId));
        return ExecuteCount($"SELECT COUNT(*) FROM dbo.Files WHERE Status = 'Active' AND VaultId IN ({idList});");
    }

    private int ExecuteCount(string sql)
    {
        using var conn = _db.CreateAndOpenConnection();
        using var cmd = new SqlCommand(sql, conn);
        object? res = cmd.ExecuteScalar();
        return res == null || res == DBNull.Value ? 0 : Convert.ToInt32(res);
    }

    private IReadOnlyList<ThreatEvent> GetRecentThreatEvents(int count)
    {
        var list = new List<ThreatEvent>();
        using var conn = _db.CreateAndOpenConnection();
        using var cmd = new SqlCommand($"SELECT TOP ({count}) * FROM dbo.ThreatEvents ORDER BY CreatedAt DESC;", conn);
        using var rdr = cmd.ExecuteReader();
        while (rdr.Read())
        {
            list.Add(new ThreatEvent
            {
                EventId = rdr.GetInt32(rdr.GetOrdinal("EventId")),
                UserId = rdr.GetInt32(rdr.GetOrdinal("UserId")),
                EventType = rdr.GetString(rdr.GetOrdinal("EventType")),
                Points = rdr.GetInt32(rdr.GetOrdinal("Points")),
                Description = rdr.IsDBNull(rdr.GetOrdinal("Description")) ? null : rdr.GetString(rdr.GetOrdinal("Description")),
                CreatedAt = DateTime.SpecifyKind(rdr.GetDateTime(rdr.GetOrdinal("CreatedAt")), DateTimeKind.Utc)
            });
        }
        return list;
    }
}
