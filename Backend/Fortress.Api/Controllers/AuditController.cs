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
    public IActionResult GetAuditLogs([FromQuery] int? userId = null, [FromQuery] string? action = null, [FromQuery] string? result = null)
    {
        var actor = HttpContext.GetCurrentUser();
        if (actor == null) return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        if (!_accessGuard.Check(actor, "AUDIT_VIEW", "AuditLog:Read"))
            throw new AccessDeniedException("AUDIT_VIEW permission required.", "AUDIT_VIEW", "AuditLog");

        var users = _userRepository.GetAll().ToDictionary(u => u.UserId, u => u);
        var entries = _auditRepository.GetRecent(250).AsEnumerable();

        if (userId.HasValue)
            entries = entries.Where(e => e.UserId == userId.Value);
        if (!string.IsNullOrWhiteSpace(action))
            entries = entries.Where(e => e.Action.Contains(action.Trim(), StringComparison.OrdinalIgnoreCase));
        if (!string.IsNullOrWhiteSpace(result))
            entries = entries.Where(e => string.Equals(e.Result.ToString(), result.Trim(), StringComparison.OrdinalIgnoreCase));

        var shaped = entries.Select(e =>
        {
            var performer = e.UserId.HasValue && users.TryGetValue(e.UserId.Value, out var u) ? u : null;
            string roleName = performer != null ? ((UserRole)performer.RoleId).ToString() : "N/A";
            return new
            {
                e.LogId,
                e.Timestamp,
                e.UserId,
                performedBy = performer?.FullName ?? "SYSTEM / ANONYMOUS",
                performerEmail = performer?.Email ?? "N/A",
                performerRole = roleName,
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

        var (isValid, tamperedLogId, message) = _auditVerifier.VerifyChain();
        int totalChecked = _auditRepository.GetAllChronological().Count;
        _auditLogger.Log(actor.UserId, "AUDIT_CHAIN_VERIFIED", $"Valid:{isValid}|Checked:{totalChecked}", AuditResult.Allowed);

        return Ok(new
        {
            isValid,
            tamperedLogId,
            totalChecked,
            message
        });
    }
}
