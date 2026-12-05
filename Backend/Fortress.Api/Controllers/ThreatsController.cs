using Fortress.Modules.Module06_VaultManagement;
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

    public ThreatsController(
        IThreatRepository threatRepository,
        IUserRepository userRepository,
        ISystemSettingRepository settingRepository,
        IAccessGuard accessGuard,
        IAuditLogger auditLogger)
    {
        _threatRepository = threatRepository;
        _userRepository = userRepository;
        _settingRepository = settingRepository;
        _accessGuard = accessGuard;
        _auditLogger = auditLogger;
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
            events = _threatRepository.GetRecentAllEvents(150).Select(e => new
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
            settings = _settingRepository.GetAll()
        });
    }

    [HttpPut("rules/{eventType}")]
    public IActionResult UpdateRule(string eventType, [FromBody] UpdateThreatRuleRequest req)
    {
        var actor = HttpContext.GetCurrentUser();
        if (actor == null) return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        bool allowed = _accessGuard.Check(actor, "USER_MANAGE", $"ThreatRule:{eventType}")
            || _accessGuard.Check(actor, "USER_LOCK", $"ThreatRule:{eventType}");
        if (!allowed)
            throw new AccessDeniedException("Super User or Security Admin permission required to edit threat rules.", "USER_MANAGE", eventType);

        var existing = _threatRepository.GetRule(eventType);
        if (existing == null && !_threatRepository.GetAllRules().Any(r => r.EventType == eventType))
            return NotFound(new ApiErrorResponse(404, "NOT_FOUND", "Threat rule not found."));

        if (req.Points < 0 || req.Points > 100)
            throw new ArgumentException("Points must be between 0 and 100.");

        _threatRepository.UpdateRule(eventType, req.Points, req.IsEnabled);
        _auditLogger.Log(actor.UserId, "THREAT_RULE_UPDATED", $"{eventType}={req.Points}|Enabled={req.IsEnabled}", AuditResult.Allowed, "WebApi", actor.IsSystemAccount);

        var updated = _threatRepository.GetAllRules().First(r => r.EventType == eventType);
        return Ok(updated);
    }
}
