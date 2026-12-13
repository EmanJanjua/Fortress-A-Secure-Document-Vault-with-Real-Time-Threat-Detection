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
public class SettingsController : ControllerBase
{
    private readonly ISystemSettingRepository _settingRepository;
    private readonly IAccessGuard _accessGuard;
    private readonly IAuditLogger _auditLogger;

    public SettingsController(
        ISystemSettingRepository settingRepository,
        IAccessGuard accessGuard,
        IAuditLogger auditLogger)
    {
        _settingRepository = settingRepository;
        _accessGuard = accessGuard;
        _auditLogger = auditLogger;
    }

    [HttpGet]
    public IActionResult GetSettings()
    {
        var user = HttpContext.GetCurrentUser();
        if (user == null) return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        if (!_accessGuard.Check(user, "USER_MANAGE", "SystemSettings:Read"))
            throw new AccessDeniedException("Super User permission required for System Settings.", "USER_MANAGE", "SystemSettings");

        return Ok(_settingRepository.GetAll());
    }

    [HttpPut("{key}")]
    public IActionResult UpdateSetting(string key, [FromBody] UpdateSettingRequest req)
    {
        var user = HttpContext.GetCurrentUser();
        if (user == null) return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        if (!_accessGuard.Check(user, "USER_MANAGE", $"SystemSettings:{key}"))
            throw new AccessDeniedException("Super User permission required for System Settings.", "USER_MANAGE", key);

        var existing = _settingRepository.GetByKey(key);
        if (existing == null) return NotFound(new ApiErrorResponse(404, "NOT_FOUND", "Setting key not found."));

        int numVal = ValidateSettingValue(key, req.Value);

        _settingRepository.UpsertSetting(key, numVal.ToString(), existing.Description);
        _auditLogger.Log(user.UserId, "SYSTEM_SETTING_UPDATED", $"{key}={numVal}", AuditResult.Allowed, "WebApi", isOverride: false);

        return Ok(_settingRepository.GetByKey(key));
    }

    private static int ValidateSettingValue(string key, string? value)
    {
        if (string.IsNullOrWhiteSpace(key))
            throw new ArgumentException("Setting key cannot be empty.", nameof(key));

        if (string.IsNullOrWhiteSpace(value))
            throw new ArgumentException("Setting value cannot be empty.", nameof(value));

        if (!int.TryParse(value.Trim(), out int numericValue) || numericValue <= 0)
            throw new ArgumentException("Setting value must be a positive whole number.", nameof(value));

        if (key.Equals("THREAT_CRITICAL_LIMIT", StringComparison.OrdinalIgnoreCase) && numericValue > 100)
            throw new ArgumentException("THREAT_CRITICAL_LIMIT cannot exceed 100.", nameof(value));

        return numericValue;
    }
}
