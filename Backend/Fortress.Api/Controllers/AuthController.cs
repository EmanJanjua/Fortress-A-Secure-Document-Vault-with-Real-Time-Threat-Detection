using Fortress.Api.DTOs;
using Fortress.Api.Middleware;
using Fortress.Core.Interfaces;
using Fortress.Modules.Module01_UserRoleManagement;
using Fortress.Services.Authentication;
using Fortress.Shared.Contracts;
using Fortress.Shared.Enums;
using Fortress.Shared.Models;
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
    private readonly OtpChallengeTokenService _challengeTokens;

    public AuthController(
        AuthenticationService authService,
        IUserRepository userRepository,
        IOtpService otpService,
        IUserSessionRepository sessionRepository,
        IAuditLogger auditLogger,
        OtpChallengeTokenService? challengeTokens = null)
    {
        _authService = authService;
        _userRepository = userRepository;
        _otpService = otpService;
        _sessionRepository = sessionRepository;
        _auditLogger = auditLogger;
        _challengeTokens = challengeTokens ?? new OtpChallengeTokenService();
    }

    [HttpPost("login")]
    public async Task<IActionResult> Login([FromBody] LoginRequest req)
    {
        string? ip = HttpContext.Connection.RemoteIpAddress?.ToString();
        string device = string.IsNullOrWhiteSpace(req.DeviceName) ? "WebBrowser" : req.DeviceName.Trim();
        var user = await _authService.InitiateLoginAsync(req.Email, req.Password, device, ip);
        string challengeToken = _challengeTokens.IssueToken(user.UserId, OtpPurpose.LOGIN);

        return Ok(new
        {
            requiresOtp = true,
            userId = user.UserId,
            email = user.Email,
            purpose = OtpPurpose.LOGIN.ToString(),
            deviceName = device,
            otpChallengeToken = challengeToken,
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

        // 1. SENSITIVE_ACTION requires an authenticated session and always targets the caller only.
        if (purpose == OtpPurpose.SENSITIVE_ACTION)
        {
            var currentUser = HttpContext.GetCurrentUser();
            if (currentUser == null)
                return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

            await _otpService.GenerateAndSendOtpAsync(currentUser, OtpPurpose.SENSITIVE_ACTION);
            return Ok(new { sent = true, purpose = purpose.ToString(), expiresInSeconds = 300 });
        }

        // 2. LOGIN resend requires a valid signed challenge token issued by POST /api/auth/login.
        if (purpose == OtpPurpose.LOGIN)
        {
            var targetUser = ResolveTargetUser(req);
            if (targetUser == null || !_challengeTokens.ValidateToken(req.OtpChallengeToken, targetUser.UserId, OtpPurpose.LOGIN))
                return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Valid login challenge token is required to resend a login OTP."));

            await _otpService.GenerateAndSendOtpAsync(targetUser, OtpPurpose.LOGIN);
            return Ok(new { sent = true, purpose = purpose.ToString(), expiresInSeconds = 300 });
        }

        // 3. REGISTER / RESET return a uniform generic 200 response to prevent account enumeration.
        if (purpose == OtpPurpose.REGISTER)
        {
            var targetUser = ResolveTargetUser(req);
            if (targetUser != null && targetUser.Status == AccountStatus.PendingVerification && !targetUser.IsLocked() && !targetUser.IsExpired())
            {
                await _otpService.GenerateAndSendOtpAsync(targetUser, OtpPurpose.REGISTER);
            }
            return Ok(new
            {
                sent = true,
                purpose = purpose.ToString(),
                message = "If an eligible pending account exists, a verification code has been sent."
            });
        }

        // OtpPurpose.RESET
        if (!string.IsNullOrWhiteSpace(req.Email))
        {
            await _authService.InitiatePasswordResetAsync(req.Email);
        }
        return Ok(new
        {
            sent = true,
            purpose = purpose.ToString(),
            message = "If an eligible account exists, a password reset code has been sent."
        });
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

    private User? ResolveTargetUser(SendOtpRequest req)
    {
        if (req.UserId.HasValue)
            return _userRepository.GetById(req.UserId.Value);

        if (!string.IsNullOrWhiteSpace(req.Email))
            return _userRepository.GetByEmail(req.Email);

        return null;
    }
}
