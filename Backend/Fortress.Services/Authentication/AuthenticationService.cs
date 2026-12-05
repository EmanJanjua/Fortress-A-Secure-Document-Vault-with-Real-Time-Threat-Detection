using Fortress.Shared.Contracts;
using Fortress.Shared.Database;
using Fortress.Shared.Models;
using Fortress.Modules.Module01_UserRoleManagement;
using Fortress.Shared.Enums;
using Fortress.Shared.Exceptions;
using Fortress.Shared.Utilities;
using Fortress.Core.Interfaces;
using Fortress.Core.Models.Domain;

namespace Fortress.Services.Authentication;

public class AuthenticationService
{
    private readonly IUserRepository _userRepository;
    private readonly IOtpService _otpService;
    private readonly IThreatEngine _threatEngine;
    private readonly IAuditLogger _auditLogger;
    private readonly IUserSessionRepository? _sessionRepository;
    private readonly ISystemSettingRepository? _settingRepository;

    private const int DefaultMaxFailedLogins = 5;
    private const int DefaultCooldownMinutes = 15;
    private const int DefaultSessionHours = 12;

    public AuthenticationService(
        IUserRepository userRepository,
        IOtpService otpService,
        IThreatEngine threatEngine,
        IAuditLogger auditLogger,
        IUserSessionRepository? sessionRepository = null,
        ISystemSettingRepository? settingRepository = null)
    {
        _userRepository = userRepository ?? throw new ArgumentNullException(nameof(userRepository));
        _otpService = otpService ?? throw new ArgumentNullException(nameof(otpService));
        _threatEngine = threatEngine ?? throw new ArgumentNullException(nameof(threatEngine));
        _auditLogger = auditLogger ?? throw new ArgumentNullException(nameof(auditLogger));
        _sessionRepository = sessionRepository;
        _settingRepository = settingRepository;
    }

    /// <summary>
    /// Registers a new user with status PendingVerification and emails registration OTP.
    /// </summary>
    public async Task<User> RegisterAsync(string fullName, string email, string password, int roleId = (int)UserRole.Member)
    {
        if (string.IsNullOrWhiteSpace(fullName)) throw new ArgumentException("Full name is required.", nameof(fullName));
        if (string.IsNullOrWhiteSpace(email)) throw new ArgumentException("Email is required.", nameof(email));
        if (string.IsNullOrWhiteSpace(password) || password.Length < 8)
            throw new ArgumentException("Password must be at least 8 characters long.", nameof(password));

        string normalizedEmail = email.Trim().ToUpperInvariant();
        if (_userRepository.GetByEmail(normalizedEmail) != null)
        {
            throw new FortressException("An account with this email address is already registered.");
        }

        byte[] salt = CryptoHelper.GenerateSalt(32);
        byte[] hash = CryptoHelper.HashPassword(password, salt);

        var newUser = new Member
        {
            FullName = fullName.Trim(),
            Email = email.Trim(),
            EmailNormalized = normalizedEmail,
            PasswordHash = hash,
            Salt = salt,
            RoleId = roleId,
            Status = AccountStatus.PendingVerification,
            ThreatScore = 0,
            IsSystemAccount = false,
            CreatedAt = DateTime.UtcNow
        };

        int userId = _userRepository.Insert(newUser);
        newUser.UserId = userId;

        // Generate and email registration verification OTP
        await _otpService.GenerateAndSendOtpAsync(newUser, OtpPurpose.REGISTER);

        _auditLogger.Log(userId, "USER_REGISTER", email, AuditResult.Allowed, "DesktopClient");
        return newUser;
    }

    /// <summary>
    /// Verifies registration OTP and activates the user account.
    /// </summary>
    public bool VerifyRegistrationOtp(int userId, string otpCode)
    {
        var user = _userRepository.GetById(userId);
        if (user == null) throw new FortressException("User account not found.");

        bool valid = _otpService.VerifyOtp(userId, OtpPurpose.REGISTER, otpCode);
        if (valid)
        {
            _userRepository.UpdateStatus(userId, AccountStatus.Active.ToString());
            _auditLogger.Log(userId, "ACCOUNT_ACTIVATED", user.Email, AuditResult.Allowed);
            return true;
        }

        return false;
    }

    /// <summary>
    /// Step 1 of Login: Verifies email, status, and PBKDF2 password. If valid, sends login OTP via email.
    /// </summary>
    public async Task<User> InitiateLoginAsync(string email, string password, string? deviceName = null, string? ipAddress = null)
    {
        if (string.IsNullOrWhiteSpace(email) || string.IsNullOrWhiteSpace(password))
            throw new ArgumentException("Email and password are required.");

        var user = _userRepository.GetByEmail(email);

        if (user == null)
        {
            _userRepository.RecordLoginAttempt(null, email, false, deviceName, ipAddress);
            _auditLogger.Log(null, "LOGIN_FAILED", email, AuditResult.Denied, deviceName);
            throw new FortressException("Invalid email or password.");
        }

        // Check permanent/threat account lock first
        if (user.IsLocked())
        {
            _userRepository.RecordLoginAttempt(user.UserId, email, false, deviceName, ipAddress);
            _auditLogger.Log(user.UserId, "LOGIN_BLOCKED_LOCKED", email, AuditResult.Denied, deviceName);
            throw new AccountLockedException($"Account is locked due to high threat score ({user.ThreatScore}/100). Contact Administrator.", user.UserId, user.ThreatScore);
        }

        // Check temporary brute-force cooldown (separate from ThreatScore)
        if (user.IsInCooldown())
        {
            _userRepository.RecordLoginAttempt(user.UserId, email, false, deviceName, ipAddress);
            _auditLogger.Log(user.UserId, "LOGIN_BLOCKED_COOLDOWN", email, AuditResult.Denied, deviceName);
            throw new AccountLockedException(
                $"Too many failed password attempts. Try again after {user.LockoutExpiresAt:HH:mm:ss} UTC.",
                user.UserId, user.ThreatScore, user.LockoutExpiresAt);
        }

        // Reset stale expired cooldown window before checking password
        if (user.LockoutExpiresAt.HasValue && user.LockoutExpiresAt.Value <= DateTime.UtcNow)
        {
            user.FailedLoginAttempts = 0;
            user.LockoutExpiresAt = null;
            _userRepository.UpdateFailedLoginState(user.UserId, 0, null);
        }

        if (user.Status == AccountStatus.PendingVerification)
        {
            throw new FortressException("Account pending email verification. Please verify your registration OTP first.");
        }

        if (user.IsExpired())
        {
            _userRepository.UpdateStatus(user.UserId, AccountStatus.Expired.ToString());
            throw new FortressException("Temporary guest account has expired.");
        }

        // Verify password using PBKDF2 constant-time check
        bool passwordValid = CryptoHelper.VerifyPassword(password, user.PasswordHash, user.Salt);

        if (!passwordValid)
        {
            int maxAttempts = GetIntSetting("MAX_FAILED_LOGIN_ATTEMPTS", DefaultMaxFailedLogins);
            int cooldownMins = GetIntSetting("FAILED_LOGIN_COOLDOWN_MINUTES", DefaultCooldownMinutes);
            byte nextAttempts = (byte)Math.Min(255, user.FailedLoginAttempts + 1);
            DateTime? cooldownUntil = nextAttempts >= maxAttempts ? DateTime.UtcNow.AddMinutes(cooldownMins) : null;

            _userRepository.UpdateFailedLoginState(user.UserId, nextAttempts, cooldownUntil);
            _userRepository.RecordLoginAttempt(user.UserId, email, false, deviceName, ipAddress);
            _threatEngine.RecordEvent(user.UserId, "WRONG_PASSWORD", $"Failed password attempt #{nextAttempts} on {deviceName ?? "unknown device"}");
            _auditLogger.Log(user.UserId, "LOGIN_FAILED_PASSWORD", email, AuditResult.Denied, deviceName);

            if (cooldownUntil.HasValue)
            {
                throw new AccountLockedException(
                    $"Account temporarily locked for {cooldownMins} minutes after {maxAttempts} failed password attempts.",
                    user.UserId, user.ThreatScore, cooldownUntil);
            }

            throw new FortressException("Invalid email or password.");
        }

        // Check for unusual hour (before 6 AM or after 11 PM)
        int currentHour = DateTime.UtcNow.Hour;
        if (currentHour < 6 || currentHour > 23)
        {
            _threatEngine.RecordEvent(user.UserId, "UNUSUAL_HOUR", $"Login at hour {currentHour} UTC");
        }

        // Password verified -> Send 2FA Login OTP to user's real email
        await _otpService.GenerateAndSendOtpAsync(user, OtpPurpose.LOGIN);
        return user;
    }

    /// <summary>
    /// Step 2 of Login (Web API): Verifies the 6-digit Login OTP, clears cooldown, and persists a UserSession row.
    /// </summary>
    public (User User, string RawSessionToken, UserSession Session) CompleteLoginSession(int userId, string otpCode, string? deviceName = null, string? ipAddress = null)
    {
        var user = _userRepository.GetById(userId) ?? throw new FortressException("User not found.");

        try
        {
            bool valid = _otpService.VerifyOtp(userId, OtpPurpose.LOGIN, otpCode);
            if (valid)
            {
                _userRepository.UpdateFailedLoginState(user.UserId, 0, null);
                _userRepository.UpdateLastLogin(user.UserId);
                _userRepository.RecordLoginAttempt(user.UserId, user.Email, true, deviceName, ipAddress);

                string rawToken = CryptoHelper.GenerateSharingToken();
                byte[] tokenHash = CryptoHelper.ComputeSha256(rawToken);
                var session = new UserSession
                {
                    SessionId = Guid.NewGuid(),
                    UserId = user.UserId,
                    SessionTokenHash = tokenHash,
                    DeviceName = deviceName ?? "WebBrowser",
                    CreatedAt = DateTime.UtcNow,
                    ExpiresAt = DateTime.UtcNow.AddHours(DefaultSessionHours),
                    LastActivityAt = DateTime.UtcNow,
                    IsRevoked = false
                };

                if (_sessionRepository != null)
                {
                    _sessionRepository.CreateSession(session);
                }
                else
                {
                    SessionManager.Instance.SetSession(user, session.SessionId);
                }

                _auditLogger.Log(user.UserId, "LOGIN_SUCCESS", user.Email, AuditResult.Allowed, deviceName);
                return (user, rawToken, session);
            }
        }
        catch (OtpInvalidException)
        {
            _threatEngine.RecordEvent(user.UserId, "WRONG_OTP", "Invalid login OTP entered");
            _auditLogger.Log(user.UserId, "LOGIN_FAILED_OTP", user.Email, AuditResult.Denied, deviceName);
            throw;
        }

        throw new FortressException("Failed to complete authentication.");
    }

    /// <summary>
    /// Legacy desktop-client login completion wrapper.
    /// </summary>
    public User CompleteLogin(int userId, string otpCode, string? deviceName = null)
    {
        var (user, _, _) = CompleteLoginSession(userId, otpCode, deviceName);
        return user;
    }

    public void LogoutSession(UserSession session, User user)
    {
        if (_sessionRepository != null)
        {
            _sessionRepository.RevokeSession(session.SessionId);
        }
        _auditLogger.Log(user.UserId, "LOGOUT", user.Email, AuditResult.Allowed, session.DeviceName);
    }

    /// <summary>
    /// Initiates password reset by sending a RESET OTP.
    /// </summary>
    public async Task InitiatePasswordResetAsync(string email)
    {
        var user = _userRepository.GetByEmail(email);
        if (user != null && !user.IsLocked())
        {
            await _otpService.GenerateAndSendOtpAsync(user, OtpPurpose.RESET);
            _auditLogger.Log(user.UserId, "PASSWORD_RESET_REQUESTED", email, AuditResult.Allowed);
        }
    }

    /// <summary>
    /// Resets password after verifying the RESET OTP.
    /// </summary>
    public void CompletePasswordReset(string email, string otpCode, string newPassword)
    {
        if (string.IsNullOrWhiteSpace(newPassword) || newPassword.Length < 8)
            throw new ArgumentException("New password must be at least 8 characters long.");

        var user = _userRepository.GetByEmail(email);
        if (user == null) throw new FortressException("User not found.");

        _otpService.VerifyOtp(user.UserId, OtpPurpose.RESET, otpCode);

        byte[] newSalt = CryptoHelper.GenerateSalt(32);
        byte[] newHash = CryptoHelper.HashPassword(newPassword, newSalt);

        user.PasswordHash = newHash;
        user.Salt = newSalt;
        _userRepository.UpdatePassword(user.UserId, newHash, newSalt);
        _userRepository.UpdateFailedLoginState(user.UserId, 0, null);
        _sessionRepository?.RevokeAllForUser(user.UserId);

        _auditLogger.Log(user.UserId, "PASSWORD_RESET_COMPLETED", email, AuditResult.Allowed);
    }

    private int GetIntSetting(string key, int fallback)
    {
        var setting = _settingRepository?.GetByKey(key);
        return setting != null && int.TryParse(setting.SettingValue, out int parsed) && parsed > 0
            ? parsed
            : fallback;
    }
}
