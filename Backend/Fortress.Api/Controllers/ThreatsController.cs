using Fortress.Modules.Module06_VaultManagement;
using Fortress.Modules.Module16_DashboardAnalytics;
using Fortress.Shared.Contracts;
using Fortress.Shared.Database;
using Fortress.Shared.Models;
using Fortress.Modules.Module01_UserRoleManagement;
using Fortress.Api.DTOs;
using Fortress.Api.Middleware;
using Fortress.Shared.Enums;
using Fortress.Shared.Exceptions;
using Fortress.Core.Interfaces;
using Microsoft.AspNetCore.Mvc;

namespace Fortress.Api.Controllers;

[ApiController]
[Route("api/[controller]")]
public class ThreatsController : ControllerBase
{
    private readonly IThreatRepository _threatRepository;
    private readonly IUserRepository _userRepository;
    private readonly ISystemSettingRepository _settingRepository;
    private readonly IAccessGuard _accessGuard;
    private readonly IAuditLogger _auditLogger;
    private readonly DatabaseConnection? _db;

    public ThreatsController(
        IThreatRepository threatRepository,
        IUserRepository userRepository,
        ISystemSettingRepository settingRepository,
        IAccessGuard accessGuard,
        IAuditLogger auditLogger,
        DatabaseConnection? db = null)
    {
        _threatRepository = threatRepository;
        _userRepository = userRepository;
        _settingRepository = settingRepository;
        _accessGuard = accessGuard;
        _auditLogger = auditLogger;
        _db = db;
    }

    [HttpGet("overview")]
    public IActionResult GetThreatOverview()
    {
        var user = HttpContext.GetCurrentUser();
        if (user == null) return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        if (!_accessGuard.Check(user, "THREAT_VIEW", "Threats:Overview"))
            throw new AccessDeniedException("THREAT_VIEW permission required.", "THREAT_VIEW", "Threats:Overview");

        var allUsers = _userRepository.GetAll();
        var userEmails = allUsers.ToDictionary(u => u.UserId, u => u.Email);
        var events = _threatRepository.GetRecentAllEvents(150);

        var highestUser = allUsers
            .OrderByDescending(u => u.ThreatScore)
            .FirstOrDefault();

        int failedLoginsCount = ThreatAnalyticsCalculator.CountFailedLogins(_db);
        var (peakDay, peakDayCount) = ThreatAnalyticsCalculator.FindHighestSuspiciousDay(_db);

        return Ok(new
        {
            users = allUsers.Select(u => new
            {
                u.UserId,
                u.FullName,
                u.Email,
                u.RoleId,
                roleName = ((UserRole)u.RoleId) switch
                {
                    UserRole.SuperUser => "Super User",
                    UserRole.SecurityAdmin => "Security Admin",
                    UserRole.VaultManager => "Vault Manager",
                    UserRole.Member => "Member",
                    UserRole.Guest => "Guest",
                    UserRole.Auditor => "Auditor",
                    _ => "Member"
                },
                status = u.Status.ToString(),
                u.ThreatScore,
                u.FailedLoginAttempts,
                u.LockoutExpiresAt,
                u.IsSystemAccount
            }),
            events = events.Select(e => new
            {
                e.EventId,
                e.UserId,
                userEmail = userEmails.GetValueOrDefault(e.UserId, ""),
                e.EventType,
                e.Points,
                e.Description,
                e.CreatedAt
            }),
            rules = _threatRepository.GetAllRules(),
            settings = _settingRepository.GetAll(),
            analytics = new
            {
                failedLoginsCount,
                lockedAccountsCount = allUsers.Count(u => u.Status == AccountStatus.Locked),
                highestThreatUser = highestUser == null ? null : new
                {
                    highestUser.UserId,
                    highestUser.FullName,
                    highestUser.Email,
                    highestUser.ThreatScore,
                    status = highestUser.Status.ToString()
                },
                highestSuspiciousDay = peakDay,
                highestSuspiciousDayCount = peakDayCount
            }
        });
    }

    [HttpPut("rules/{eventType}")]
    public IActionResult UpdateRule(string eventType, [FromBody] UpdateThreatRuleRequest req)
    {
        var actor = HttpContext.GetCurrentUser();
        if (actor == null) return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        var perms = _userRepository.GetUserPermissions(actor.UserId);
        string requiredPerm = (!actor.IsSystemAccount && !perms.Contains("USER_MANAGE", StringComparer.OrdinalIgnoreCase) && perms.Contains("USER_LOCK", StringComparer.OrdinalIgnoreCase))
            ? "USER_LOCK"
            : "USER_MANAGE";

        if (!_accessGuard.Check(actor, requiredPerm, $"ThreatRule:{eventType}"))
            throw new AccessDeniedException("Super User or Security Admin permission required to edit threat rules.", requiredPerm, eventType);

        var existing = _threatRepository.GetRule(eventType);
        if (existing == null && !_threatRepository.GetAllRules().Any(r => r.EventType == eventType))
            return NotFound(new ApiErrorResponse(404, "NOT_FOUND", "Threat rule not found."));

        if (req.Points < 0 || req.Points > 100)
            throw new ArgumentException("Points must be between 0 and 100.");

        _threatRepository.UpdateRule(eventType, req.Points, req.IsEnabled);
        _auditLogger.Log(actor.UserId, "THREAT_RULE_UPDATED", $"{eventType}={req.Points}|Enabled={req.IsEnabled}", AuditResult.Allowed, "WebApi", isOverride: false);

        var updated = _threatRepository.GetAllRules().First(r => r.EventType == eventType);
        return Ok(updated);
    }

    [HttpGet("analytics/export-csv")]
    public IActionResult ExportAnalyticsCsv()
    {
        var user = HttpContext.GetCurrentUser();
        if (user == null) return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        if (!_accessGuard.Check(user, "THREAT_VIEW", "Threats:ExportCsv"))
            throw new AccessDeniedException("THREAT_VIEW permission required.", "THREAT_VIEW", "Threats:ExportCsv");

        var allUsers = _userRepository.GetAll();
        var highestUser = allUsers.OrderByDescending(u => u.ThreatScore).FirstOrDefault();
        var (peakDay, peakDayCount) = ThreatAnalyticsCalculator.FindHighestSuspiciousDay(_db);

        var summary = new SecurityAnalyticsSummary
        {
            FailedLoginsCount = ThreatAnalyticsCalculator.CountFailedLogins(_db),
            LockedAccountsCount = allUsers.Count(u => u.Status == AccountStatus.Locked),
            HighestThreatUserId = highestUser?.UserId ?? 0,
            HighestThreatUserName = highestUser?.FullName ?? "None",
            HighestThreatUserEmail = highestUser?.Email ?? "N/A",
            HighestThreatScore = highestUser?.ThreatScore ?? 0,
            HighestThreatStatus = highestUser?.Status.ToString() ?? "N/A",
            HighestSuspiciousDay = peakDay,
            HighestSuspiciousDayCount = peakDayCount
        };

        string csv = ThreatAnalyticsCalculator.BuildAnalyticsCsv(summary);
        _auditLogger.Log(user.UserId, "THREAT_ANALYTICS_EXPORTED", "fortress_security_analytics.csv", AuditResult.Allowed);
        return File(System.Text.Encoding.UTF8.GetBytes(csv), "text/csv", "fortress_security_analytics.csv");
    }
}
