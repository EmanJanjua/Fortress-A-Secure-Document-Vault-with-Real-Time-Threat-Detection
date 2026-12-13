using Fortress.Shared.Contracts;
using Fortress.Shared.Database;
using Fortress.Shared.Models;
using Fortress.Modules.Module01_UserRoleManagement;
using Fortress.Shared.Constants;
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
    private readonly DatabaseConnection? _db;

    private const int DefaultMaxFailedLogins = 5;
    private const int DefaultCooldownMinutes = 15;
    private const int DefaultSessionHours = 12;

    public AuthenticationService(
        IUserRepository userRepository,
        IOtpService otpService,
        IThreatEngine threatEngine,
        IAuditLogger auditLogger,
        IUserSessionRepository? sessionRepository = null,
        ISystemSettingRepository? settingRepository = null,
        DatabaseConnection? db = null)
    {
        _userRepository = userRepository ?? throw new ArgumentNullException(nameof(userRepository));
        _otpService = otpService ?? throw new ArgumentNullException(nameof(otpService));
        _threatEngine = threatEngine ?? throw new ArgumentNullException(nameof(threatEngine));
        _auditLogger = auditLogger ?? throw new ArgumentNullException(nameof(auditLogger));
        _sessionRepository = sessionRepository;
        _settingRepository = settingRepository;
        _db = db;
    }

    /// <summary>
    /// Registers a new user with status PendingVerification and emails registration OTP.
    /// </summary>
    public async Task<User> RegisterAsync(string fullName, string email, string password, int roleId = (int)UserRole.Member)
    {
        ValidateRegistrationInputs(fullName, email, password);

        string normalizedEmail = email.Trim().ToUpperInvariant();
        var existingUser = _userRepository.GetByEmail(normalizedEmail);
        if (existingUser != null)
        {
            if (existingUser.Status != AccountStatus.PendingVerification)
            {
                throw new FortressException("An account with this email address is already registered.");
            }

            // Allow unverified pending registrations to update details and resend a fresh REGISTER OTP.
            var refreshed = CreateSaltedCredentials(password);
            existingUser.FullName = fullName.Trim();
            _userRepository.Update(existingUser);
            _userRepository.UpdatePassword(existingUser.UserId, refreshed.PasswordHash, refreshed.Salt);
            await _otpService.GenerateAndSendOtpAsync(existingUser, OtpPurpose.REGISTER);
            _auditLogger.Log(existingUser.UserId, "USER_REGISTER_RESEND", email, AuditResult.Allowed, "DesktopClient");
            return existingUser;
        }

        var credentials = CreateSaltedCredentials(password);

        var newUser = new Member
        {
            FullName = fullName.Trim(),
            Email = email.Trim(),
            EmailNormalized = normalizedEmail,
            PasswordHash = credentials.PasswordHash,
            Salt = credentials.Salt,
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
            _auditLogger.Log(user.UserId, "LOGIN_BLOCKED_PENDING", email, AuditResult.Denied, deviceName);
            throw new FortressException("Account pending email verification. Please verify your registration OTP first.");
        }

        if (user.IsExpired())
        {
            _userRepository.UpdateStatus(user.UserId, AccountStatus.Expired.ToString());
            _auditLogger.Log(user.UserId, "LOGIN_BLOCKED_EXPIRED", email, AuditResult.Denied, deviceName);
            throw new FortressException("Temporary guest account has expired.");
        }

        // Verify password using constant-time PBKDF2 helper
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
        DateTime utcNow = DateTime.UtcNow;
        if (IsUnusualHour(utcNow))
        {
            _threatEngine.RecordEvent(user.UserId, "UNUSUAL_HOUR", $"Login at hour {utcNow.Hour} UTC");
        }

        // Check if user is logging in from a new device (after already having prior successful logins)
        if (IsUnrecognizedDevice(user.UserId, deviceName))
        {
            _threatEngine.RecordEvent(user.UserId, "NEW_DEVICE", $"Login from unrecognized device: {deviceName}");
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
        ValidateNewPassword(newPassword);

        var user = _userRepository.GetByEmail(email);
        if (user == null) throw new FortressException("User not found.");

        _otpService.VerifyOtp(user.UserId, OtpPurpose.RESET, otpCode);

        var credentials = CreateSaltedCredentials(newPassword);

        user.PasswordHash = credentials.PasswordHash;
        user.Salt = credentials.Salt;
        _userRepository.UpdatePassword(user.UserId, credentials.PasswordHash, credentials.Salt);
        _userRepository.UpdateFailedLoginState(user.UserId, 0, null);
        _sessionRepository?.RevokeAllForUser(user.UserId);

        _auditLogger.Log(user.UserId, "PASSWORD_RESET_COMPLETED", email, AuditResult.Allowed);
    }

    private int GetIntSetting(string key, int fallback)
    {
        var setting = _settingRepository?.GetByKey(key);
        return int.TryParse(setting?.SettingValue?.Trim(), out int parsed) && parsed > 0 ? parsed : fallback;
    }

    private static void ValidateRegistrationInputs(string fullName, string email, string password)
    {
        if (string.IsNullOrWhiteSpace(fullName))
            throw new ArgumentException("Full name is required.", nameof(fullName));
        if (string.IsNullOrWhiteSpace(email) || !email.Contains('@') || !email.Contains('.'))
            throw new ArgumentException("A valid email address is required.", nameof(email));
        ValidateNewPassword(password);
    }

    private static void ValidateNewPassword(string password)
    {
        if (string.IsNullOrWhiteSpace(password) || password.Length < SecurityDefaults.MinimumPasswordLength)
            throw new ArgumentException($"Password must be at least {SecurityDefaults.MinimumPasswordLength} characters long.", nameof(password));
    }

    private static (byte[] PasswordHash, byte[] Salt) CreateSaltedCredentials(string password)
    {
        ValidateNewPassword(password);
        byte[] salt = CryptoHelper.GenerateSalt(32);
        byte[] hash = CryptoHelper.HashPassword(password, salt);
        return (hash, salt);
    }

    private static bool IsUnusualHour(DateTime utcNow) => utcNow.Hour < 6 || utcNow.Hour > 23;

    private bool IsUnrecognizedDevice(int userId, string? deviceName)
    {
        if (_db == null || string.IsNullOrWhiteSpace(deviceName))
            return false;

        try
        {
            using var conn = _db.CreateAndOpenConnection();
            using var priorCmd = conn.CreateCommand();
            priorCmd.CommandText = "SELECT COUNT(*) FROM dbo.LoginAttempts WHERE UserId = @UserId AND Success = 1;";
            priorCmd.Parameters.AddWithValue("@UserId", userId);
            if (Convert.ToInt32(priorCmd.ExecuteScalar() ?? 0) == 0)
                return false;

            using var deviceCmd = conn.CreateCommand();
            deviceCmd.CommandText = "SELECT COUNT(*) FROM dbo.LoginAttempts WHERE UserId = @UserId AND Success = 1 AND DeviceName = @DeviceName;";
            deviceCmd.Parameters.AddWithValue("@UserId", userId);
            deviceCmd.Parameters.AddWithValue("@DeviceName", deviceName.Trim());
            return Convert.ToInt32(deviceCmd.ExecuteScalar() ?? 0) == 0;
        }
        catch { return false; }
    }
}
