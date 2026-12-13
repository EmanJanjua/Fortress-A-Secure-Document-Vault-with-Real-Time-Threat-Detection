using Fortress.Shared.Constants;
using Fortress.Shared.Contracts;
using Fortress.Shared.Database;
using Fortress.Shared.Models;
using Fortress.Modules.Module01_UserRoleManagement;
using Fortress.Api.DTOs;
using Fortress.Api.Middleware;
using Fortress.Shared.Enums;
using Fortress.Shared.Exceptions;
using Fortress.Shared.Utilities;
using Fortress.Core.Interfaces;
using Microsoft.AspNetCore.Mvc;

namespace Fortress.Api.Controllers;

[ApiController]
[Route("api/audit-logs")]
public class AuditController : ControllerBase
{
    private readonly IAuditRepository _auditRepository;
    private readonly IAuditLogger _auditLogger;
    private readonly IAuditVerifier _auditVerifier;
    private readonly IUserRepository _userRepository;
    private readonly IAccessGuard _accessGuard;

    public AuditController(
        IAuditRepository auditRepository,
        IAuditLogger auditLogger,
        IAuditVerifier auditVerifier,
        IUserRepository userRepository,
        IAccessGuard accessGuard)
    {
        _auditRepository = auditRepository;
        _auditLogger = auditLogger;
        _auditVerifier = auditVerifier;
        _userRepository = userRepository;
        _accessGuard = accessGuard;
    }

    [HttpGet]
    public IActionResult GetAuditLogs(
        [FromQuery] int? userId = null,
        [FromQuery] int? roleId = null,
        [FromQuery] string? action = null,
        [FromQuery] string? category = null,
        [FromQuery] string? result = null,
        [FromQuery] bool? isOverride = null,
        [FromQuery] DateTime? fromUtc = null,
        [FromQuery] DateTime? toUtc = null,
        [FromQuery] int limit = 1000)
    {
        var actor = HttpContext.GetCurrentUser();
        if (actor == null) return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        if (!_accessGuard.Check(actor, "AUDIT_VIEW", "AuditLog:Read"))
            throw new AccessDeniedException("AUDIT_VIEW permission required.", "AUDIT_VIEW", "AuditLog");

        var users = _userRepository.GetAll().ToDictionary(u => u.UserId, u => u);

        IReadOnlyList<Core.Models.Domain.AuditEntry> rawEntries = _auditRepository is IAtomicAuditRepository atomicRepo
            ? atomicRepo.Search(userId, roleId, action, result, isOverride, fromUtc, toUtc, limit)
            : _auditRepository.GetAllChronological().OrderByDescending(e => e.LogId).Take(Math.Clamp(limit, 1, 5000)).ToList();

        IEnumerable<Core.Models.Domain.AuditEntry> entries = rawEntries;
        if (_auditRepository is not IAtomicAuditRepository)
        {
            if (userId.HasValue) entries = entries.Where(e => e.UserId == userId.Value);
            if (roleId.HasValue) entries = entries.Where(e => e.UserId.HasValue && users.TryGetValue(e.UserId.Value, out var u) && u.RoleId == roleId.Value);
            if (!string.IsNullOrWhiteSpace(action)) entries = entries.Where(e => e.Action.Contains(action.Trim(), StringComparison.OrdinalIgnoreCase));
            if (!string.IsNullOrWhiteSpace(result)) entries = entries.Where(e => string.Equals(e.Result.ToString(), result.Trim(), StringComparison.OrdinalIgnoreCase));
            if (isOverride.HasValue) entries = entries.Where(e => e.IsOverride == isOverride.Value);
            if (fromUtc.HasValue) entries = entries.Where(e => e.Timestamp >= fromUtc.Value);
            if (toUtc.HasValue) entries = entries.Where(e => e.Timestamp <= toUtc.Value);
        }

        if (!string.IsNullOrWhiteSpace(category))
        {
            string cat = category.Trim();
            entries = entries.Where(e => string.Equals(ClassifyAction(e.Action), cat, StringComparison.OrdinalIgnoreCase));
        }

        var shaped = entries.Select(e =>
        {
            var performer = e.UserId.HasValue && users.TryGetValue(e.UserId.Value, out var u) ? u : null;
            string roleName = performer != null ? RoleNames.FromRoleId(performer.RoleId) : "System";
            return new
            {
                e.LogId,
                e.Timestamp,
                e.UserId,
                performedBy = performer?.FullName ?? "SYSTEM / ANONYMOUS",
                performerEmail = performer?.Email ?? "N/A",
                performerRoleId = performer?.RoleId,
                performerRole = roleName,
                category = ClassifyAction(e.Action),
                e.Action,
                e.Resource,
                result = e.Result.ToString(),
                e.IpOrDevice,
                e.IsOverride,
                prevHash = CryptoHelper.ToHexString(e.PrevHash),
                entryHash = CryptoHelper.ToHexString(e.EntryHash)
            };
        });

        return Ok(shaped);
    }

    [HttpPost("verify")]
    public IActionResult VerifyChain()
    {
        var actor = HttpContext.GetCurrentUser();
        if (actor == null) return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        if (!_accessGuard.Check(actor, "AUDIT_VERIFY", "AuditLog:Verify"))
            throw new AccessDeniedException("AUDIT_VERIFY permission required.", "AUDIT_VERIFY", "AuditLog");

        var report = _auditVerifier.VerifyChainDetailed();

        if (!string.Equals(report.Status, "VerificationCouldNotBeCompleted", StringComparison.Ordinal))
        {
            _auditLogger.Log(
                actor.UserId,
                "AUDIT_CHAIN_VERIFIED",
                $"Status:{report.Status}|Checked:{report.TotalChecked}|Broken:{report.BrokenCount}",
                report.IsValid ? AuditResult.Allowed : AuditResult.Denied);
        }

        return Ok(new
        {
            status = report.Status,
            isValid = report.IsValid,
            tamperedLogId = report.TamperedLogId,
            totalChecked = report.TotalChecked,
            brokenCount = report.BrokenCount,
            brokenLogIds = report.BrokenLogIds,
            message = report.Message
        });
    }

    private static string ClassifyAction(string action)
    {
        if (string.IsNullOrWhiteSpace(action)) return "System";
        string a = action.ToUpperInvariant();
        if (a.Contains("LOGIN") || a.Contains("LOGOUT") || a.Contains("OTP") || a.Contains("PASSWORD") || a.Contains("SESSION")) return "Auth";
        if (a.Contains("USER") || a.Contains("ROLE") || a.Contains("PROFILE") || a.Contains("ACCOUNT")) return "Users";
        if (a.Contains("VAULT")) return "Vaults";
        if (a.Contains("FILE")) return "Files";
        if (a.Contains("SHARE") || a.Contains("GUEST")) return "Sharing";
        if (a.Contains("THREAT") || a.Contains("SECURITY")) return "Threats";
        if (a.Contains("AUDIT")) return "Audit";
        return "System";
    }
}
