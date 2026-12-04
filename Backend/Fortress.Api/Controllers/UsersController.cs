using Fortress.Api.DTOs;
using Fortress.Api.Middleware;
using Fortress.Core.Enums;
using Fortress.Core.Exceptions;
using Fortress.Core.Factories;
using Fortress.Core.Helpers;
using Fortress.Core.Interfaces;
using Fortress.Core.Models.Domain.Users;
using Microsoft.AspNetCore.Mvc;

namespace Fortress.Api.Controllers;

[ApiController]
[Route("api/[controller]")]
public class UsersController : ControllerBase
{
    private readonly IUserRepository _userRepository;
    private readonly IUserSessionRepository _sessionRepository;
    private readonly IAccessGuard _accessGuard;
    private readonly IOtpService _otpService;
    private readonly IAuditLogger _auditLogger;

    public UsersController(
        IUserRepository userRepository,
        IUserSessionRepository sessionRepository,
        IAccessGuard accessGuard,
        IOtpService otpService,
        IAuditLogger auditLogger)
    {
        _userRepository = userRepository;
        _sessionRepository = sessionRepository;
        _accessGuard = accessGuard;
        _otpService = otpService;
        _auditLogger = auditLogger;
    }

    [HttpGet]
    public IActionResult GetUsers()
    {
        var actor = HttpContext.GetCurrentUser();
        if (actor == null) return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        bool canList = _accessGuard.Check(actor, "USER_MANAGE", "Users:List")
            || _accessGuard.Check(actor, "USER_LOCK", "Users:List")
            || actor.RoleId == (int)UserRole.VaultManager;

        if (!canList)
            throw new AccessDeniedException("Permission denied to inspect user directory.", "USER_MANAGE", "Users:List");

        var users = _userRepository.GetAll().Select(u => MapUserDto(u, actor.IsSystemAccount || actor.RoleId <= 2));
        return Ok(users);
    }

    [HttpGet("{userId:int}")]
    public IActionResult GetUserById(int userId)
    {
        var actor = HttpContext.GetCurrentUser();
        if (actor == null) return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        if (!_accessGuard.Check(actor, "USER_MANAGE", $"User:{userId}") && actor.UserId != userId)
            throw new AccessDeniedException("Permission denied to view user profile.", "USER_MANAGE", $"User:{userId}");

        var target = _userRepository.GetById(userId);
        if (target == null) return NotFound(new ApiErrorResponse(404, "NOT_FOUND", "User not found."));

        return Ok(MapUserDto(target, true));
    }

    [HttpPost]
    public IActionResult CreateUser([FromBody] CreateUserRequest req)
    {
        var actor = HttpContext.GetCurrentUser();
        if (actor == null) return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        if (!_accessGuard.Check(actor, "USER_MANAGE", req.Email))
            throw new AccessDeniedException("Super User permission required to create accounts.", "USER_MANAGE", req.Email);

        if (string.IsNullOrWhiteSpace(req.FullName) || string.IsNullOrWhiteSpace(req.Email) || string.IsNullOrWhiteSpace(req.Password) || req.Password.Length < 8)
            throw new ArgumentException("FullName, valid Email, and Password (>= 8 chars) are required.");

        string normalized = req.Email.Trim().ToUpperInvariant();
        if (_userRepository.GetByEmail(normalized) != null)
            return Conflict(new ApiErrorResponse(409, "CONFLICT", "An account with this email already exists."));

        if (!Enum.IsDefined(typeof(UserRole), req.RoleId))
            throw new ArgumentException("Invalid RoleId.");

        byte[] salt = CryptoHelper.GenerateSalt(32);
        byte[] hash = CryptoHelper.HashPassword(req.Password, salt);

        var created = UserFactory.CreateUser(
            req.RoleId, 0, req.FullName.Trim(), req.Email.Trim(), normalized,
            hash, salt, AccountStatus.Active, 0, false, req.ExpiryDate, DateTime.UtcNow, null, null);

        created.UserId = _userRepository.Insert(created);
        _auditLogger.Log(actor.UserId, "USER_CREATED", $"UserId:{created.UserId}|{created.Email}", AuditResult.Allowed);

        return StatusCode(StatusCodes.Status201Created, MapUserDto(created, true));
    }

    [HttpPut("{userId:int}")]
    public IActionResult UpdateUser(int userId, [FromBody] UpdateUserRequest req)
    {
        var actor = HttpContext.GetCurrentUser();
        if (actor == null) return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        if (!_accessGuard.Check(actor, "USER_MANAGE", $"User:{userId}"))
            throw new AccessDeniedException("Permission denied to edit user.", "USER_MANAGE", $"User:{userId}");

        var target = _userRepository.GetById(userId);
        if (target == null) return NotFound(new ApiErrorResponse(404, "NOT_FOUND", "User not found."));

        if (target.IsSystemAccount && req.RoleId != target.RoleId)
            throw new AccessDeniedException("Protected Super User role cannot be demoted or changed.", "ROLE_CHANGE", $"User:{userId}");

        if (req.RoleId != target.RoleId && !actor.IsSystemAccount)
        {
            if (!_accessGuard.Check(actor, "ROLE_CHANGE", $"User:{userId}"))
                throw new AccessDeniedException("ROLE_CHANGE permission required.", "ROLE_CHANGE", $"User:{userId}");

            if (string.IsNullOrWhiteSpace(req.StepUpOtp))
                throw new AccessDeniedException("Role changes require Step-Up OTP verification.", "ROLE_CHANGE", $"User:{userId}");

            _otpService.VerifyOtp(actor.UserId, OtpPurpose.SENSITIVE_ACTION, req.StepUpOtp);
        }

        if (!Enum.IsDefined(typeof(UserRole), req.RoleId))
            throw new ArgumentException("Invalid RoleId.");
        if (!Enum.TryParse<AccountStatus>(req.Status, true, out var status))
            throw new ArgumentException("Invalid AccountStatus.");

        target.FullName = string.IsNullOrWhiteSpace(req.FullName) ? target.FullName : req.FullName.Trim();
        target.RoleId = req.RoleId;
        target.Status = target.IsSystemAccount ? AccountStatus.Active : status;
        target.ExpiryDate = req.ExpiryDate;

        _userRepository.Update(target);
        _auditLogger.Log(actor.UserId, "USER_UPDATED", $"UserId:{userId}|Role:{target.RoleId}|Status:{target.Status}", AuditResult.Allowed, null, actor.IsSystemAccount);

        return Ok(MapUserDto(target, true));
    }

    [HttpPut("me")]
    public IActionResult UpdateMyProfile([FromBody] UpdateProfileRequest req)
    {
        var actor = HttpContext.GetCurrentUser();
        if (actor == null) return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        if (string.IsNullOrWhiteSpace(req.FullName))
            throw new ArgumentException("FullName cannot be empty.");

        actor.FullName = req.FullName.Trim();
        _userRepository.Update(actor);
        _auditLogger.Log(actor.UserId, "PROFILE_UPDATE", actor.Email, AuditResult.Allowed);

        return Ok(MapUserDto(actor, true));
    }

    [HttpPost("{userId:int}/lock")]
    public IActionResult LockUser(int userId, [FromBody] LockUserRequest? req)
    {
        var actor = HttpContext.GetCurrentUser();
        if (actor == null) return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        if (!_accessGuard.Check(actor, "USER_LOCK", $"User:{userId}"))
            throw new AccessDeniedException("USER_LOCK permission required.", "USER_LOCK", $"User:{userId}");

        var target = _userRepository.GetById(userId);
        if (target == null) return NotFound(new ApiErrorResponse(404, "NOT_FOUND", "User not found."));
        if (target.IsSystemAccount)
            throw new AccessDeniedException("The system Super User cannot be locked.", "USER_LOCK", $"User:{userId}");

        string reason = string.IsNullOrWhiteSpace(req?.Reason) ? "Security administrator lock" : req!.Reason!.Trim();
        _userRepository.LockUser(userId, reason);
        _sessionRepository.RevokeAllForUser(userId);
        _auditLogger.Log(actor.UserId, "ACCOUNT_LOCKED", $"UserId:{userId}|{reason}", AuditResult.Allowed, null, actor.IsSystemAccount);

        return Ok(new { locked = true, userId, status = AccountStatus.Locked.ToString() });
    }

    [HttpPost("{userId:int}/unlock")]
    public IActionResult UnlockUser(int userId, [FromBody] UnlockUserRequest? req)
    {
        var actor = HttpContext.GetCurrentUser();
        if (actor == null) return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        if (!_accessGuard.Check(actor, "USER_UNLOCK", $"User:{userId}"))
            throw new AccessDeniedException("USER_UNLOCK permission required.", "USER_UNLOCK", $"User:{userId}");

        var target = _userRepository.GetById(userId);
        if (target == null) return NotFound(new ApiErrorResponse(404, "NOT_FOUND", "User not found."));

        _userRepository.UpdateStatus(userId, AccountStatus.Active.ToString());
        _userRepository.UpdateFailedLoginState(userId, 0, null);
        if (req?.ResetThreatScore ?? true)
        {
            _userRepository.UpdateThreatScore(userId, 0);
        }

        _auditLogger.Log(actor.UserId, "ACCOUNT_UNLOCKED", $"UserId:{userId}|ResetScore:{req?.ResetThreatScore ?? true}", AuditResult.Allowed, null, actor.IsSystemAccount);
        return Ok(new { unlocked = true, userId, status = AccountStatus.Active.ToString() });
    }

    private static object MapUserDto(User u, bool includeSecurityDetails) => new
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
        u.ExpiryDate,
        threatScore = includeSecurityDetails ? u.ThreatScore : 0,
        failedLoginAttempts = includeSecurityDetails ? u.FailedLoginAttempts : (byte)0,
        lockoutExpiresAt = includeSecurityDetails ? u.LockoutExpiresAt : null,
        u.IsSystemAccount,
        u.CreatedAt,
        u.LastLoginAt
    };
}
