using Fortress.Shared.Contracts;
using Fortress.Shared.Database;
using Fortress.Shared.Models;
using Fortress.Modules.Module01_UserRoleManagement;
using Fortress.Api.DTOs;
using Fortress.Api.Middleware;
using Fortress.Shared.Enums;
using Fortress.Shared.Exceptions;
using Fortress.Core.Interfaces;
using Fortress.Services.Authentication;
using Microsoft.AspNetCore.Mvc;

namespace Fortress.Api.Controllers;

[ApiController]
[Route("api/[controller]")]
public class AuthController : ControllerBase
{
    private readonly AuthenticationService _authService;
    private readonly IUserRepository _userRepository;
    private readonly IOtpService _otpService;
    private readonly IUserSessionRepository _sessionRepository;
    private readonly IAuditLogger _auditLogger;

    public AuthController(
        AuthenticationService authService,
        IUserRepository userRepository,
        IOtpService otpService,
        IUserSessionRepository sessionRepository,
        IAuditLogger auditLogger)
    {
        _authService = authService;
        _userRepository = userRepository;
        _otpService = otpService;
        _sessionRepository = sessionRepository;
        _auditLogger = auditLogger;
    }

    [HttpPost("login")]
    public async Task<IActionResult> Login([FromBody] LoginRequest req)
    {
        string? ip = HttpContext.Connection.RemoteIpAddress?.ToString();
        string device = string.IsNullOrWhiteSpace(req.DeviceName) ? "WebBrowser" : req.DeviceName.Trim();
        var user = await _authService.InitiateLoginAsync(req.Email, req.Password, device, ip);

        return Ok(new
        {
            requiresOtp = true,
            userId = user.UserId,
            email = user.Email,
            purpose = OtpPurpose.LOGIN.ToString(),
            deviceName = device,
            message = "Credentials verified. A 6-digit login OTP has been dispatched."
        });
    }

    [HttpPost("register")]
    public async Task<IActionResult> Register([FromBody] RegisterRequest req)
    {
        var user = await _authService.RegisterAsync(req.FullName, req.Email, req.Password);
        return StatusCode(StatusCodes.Status201Created, new
        {
            userId = user.UserId,
            email = user.Email,
            status = user.Status.ToString(),
            purpose = OtpPurpose.REGISTER.ToString(),
            message = "Account registered. Check your email for the verification OTP."
        });
    }

    [HttpPost("otp/send")]
    public async Task<IActionResult> SendOtp([FromBody] SendOtpRequest req)
    {
        if (!Enum.TryParse<OtpPurpose>(req.Purpose ?? nameof(OtpPurpose.SENSITIVE_ACTION), true, out var purpose))
            throw new ArgumentException("Invalid OTP purpose.");

        var currentUser = HttpContext.GetCurrentUser();
        var targetUser = currentUser
            ?? (req.UserId.HasValue ? _userRepository.GetById(req.UserId.Value) : null)
            ?? (!string.IsNullOrWhiteSpace(req.Email) ? _userRepository.GetByEmail(req.Email) : null);

        if (targetUser == null)
            return NotFound(new ApiErrorResponse(404, "NOT_FOUND", "Target user not found."));

        await _otpService.GenerateAndSendOtpAsync(targetUser, purpose);
        return Ok(new { sent = true, purpose = purpose.ToString(), expiresInSeconds = 300 });
    }

    [HttpPost("verify-otp")]
    public IActionResult VerifyOtp([FromBody] VerifyOtpRequest req)
    {
        if (!Enum.TryParse<OtpPurpose>(req.Purpose, true, out var purpose))
            throw new ArgumentException("Invalid OTP purpose.");

        if (purpose == OtpPurpose.REGISTER)
        {
            int uid = req.UserId ?? throw new ArgumentException("UserId is required for registration verification.");
            bool ok = _authService.VerifyRegistrationOtp(uid, req.OtpCode);
            return Ok(new { activated = ok, status = AccountStatus.Active.ToString() });
        }

        if (purpose == OtpPurpose.LOGIN)
        {
            int uid = req.UserId
                ?? (!string.IsNullOrWhiteSpace(req.Email) ? _userRepository.GetByEmail(req.Email)?.UserId : null)
                ?? throw new ArgumentException("UserId or Email is required.");

            string? ip = HttpContext.Connection.RemoteIpAddress?.ToString();
            var (user, rawToken, session) = _authService.CompleteLoginSession(uid, req.OtpCode, req.DeviceName, ip);
            var permissions = _userRepository.GetUserPermissions(user.UserId);

            return Ok(new
            {
                sessionToken = rawToken,
                sessionId = session.SessionId,
                expiresAt = session.ExpiresAt,
                user = new
                {
                    user.UserId,
                    user.FullName,
                    user.Email,
                    user.RoleId,
                    status = user.Status.ToString(),
                    user.ThreatScore,
                    user.IsSystemAccount,
                    user.ExpiryDate,
                    permissions
                }
            });
        }

        if (purpose == OtpPurpose.SENSITIVE_ACTION)
        {
            var currentUser = HttpContext.GetCurrentUser();
            var currentSession = HttpContext.GetCurrentSession();
            if (currentUser == null || currentSession == null)
                return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

            _otpService.VerifyOtp(currentUser.UserId, OtpPurpose.SENSITIVE_ACTION, req.OtpCode);

            DateTime? stepUpExpiresAt = null;
            if (req.VaultId.HasValue && req.VaultId.Value > 0)
            {
                stepUpExpiresAt = DateTime.UtcNow.AddMinutes(10);
                _sessionRepository.GrantTopSecretAccess(currentSession.SessionId, req.VaultId.Value, stepUpExpiresAt.Value);
                _auditLogger.Log(currentUser.UserId, "TOP_SECRET_STEP_UP_GRANTED", $"VaultId:{req.VaultId.Value}", AuditResult.Allowed, currentSession.DeviceName);
            }

            return Ok(new { verified = true, vaultId = req.VaultId, stepUpExpiresAt });
        }

        throw new ArgumentException("Use password-reset/confirm to finalize RESET OTP verification.");
    }

    [HttpPost("password-reset/request")]
    public async Task<IActionResult> RequestPasswordReset([FromBody] PasswordResetRequestDto req)
    {
        await _authService.InitiatePasswordResetAsync(req.Email);
        return Ok(new { message = "If an eligible account exists, a password reset OTP has been sent." });
    }

    [HttpPost("password-reset/confirm")]
    public IActionResult ConfirmPasswordReset([FromBody] PasswordResetConfirmDto req)
    {
        _authService.CompletePasswordReset(req.Email, req.OtpCode, req.NewPassword);
        return Ok(new { reset = true });
    }

    [HttpPost("logout")]
    public IActionResult Logout()
    {
        var user = HttpContext.GetCurrentUser();
        var session = HttpContext.GetCurrentSession();
        if (user != null && session != null)
        {
            _authService.LogoutSession(session, user);
        }
        return Ok(new { loggedOut = true });
    }
}
