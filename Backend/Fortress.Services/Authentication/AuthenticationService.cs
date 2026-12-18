using Fortress.Shared.Constants;
using Fortress.Shared.Contracts;
using Fortress.Shared.Database;
using Fortress.Shared.Models;
using Fortress.Modules.Module01_UserRoleManagement;
using Fortress.Modules.Module02_Authentication;
using Fortress.Modules.Module04_PasswordReset;
using Fortress.Modules.Module11_ThreatDetection;
using Fortress.Modules.Module17_SystemConfiguration;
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
    /// When password is null/empty (standard Sign Up), zero-byte sentinel credentials are stored until approval + setup.
    /// </summary>
    public async Task<User> RegisterAsync(string fullName, string email, string? password = null, int roleId = (int)UserRole.Member)
    {
        bool hasUpfrontPassword = !string.IsNullOrWhiteSpace(password);
        if (hasUpfrontPassword)
            AuthenticationWorkflow.ValidateRegistrationInputs(fullName, email, password!);
        else
            AuthenticationWorkflow.ValidateRegistrationProfileInputs(fullName, email);

        string normalizedEmail = email.Trim().ToUpperInvariant();
        var existingUser = _userRepository.GetByEmail(normalizedEmail);
        if (existingUser != null)
        {
            if (existingUser.Status != AccountStatus.PendingVerification)
            {
                throw new FortressException("An account with this email address is already registered.");
            }

            // Allow unverified pending registrations to update details and resend a fresh REGISTER OTP.
            existingUser.FullName = fullName.Trim();
            _userRepository.Update(existingUser);
            if (hasUpfrontPassword)
            {
                var refreshed = PasswordResetHelper.CreateSaltedCredentials(password!);
                _userRepository.UpdatePassword(existingUser.UserId, refreshed.PasswordHash, refreshed.Salt);
            }
            await _otpService.GenerateAndSendOtpAsync(existingUser, OtpPurpose.REGISTER);
            _auditLogger.Log(existingUser.UserId, "USER_REGISTER_RESEND", email, AuditResult.Allowed, "DesktopClient");
            return existingUser;
        }

        byte[] passwordHash = Array.Empty<byte>();
        byte[] salt = Array.Empty<byte>();
        if (hasUpfrontPassword)
        {
            var credentials = PasswordResetHelper.CreateSaltedCredentials(password!);
            passwordHash = credentials.PasswordHash;
            salt = credentials.Salt;
        }

        var newUser = new Member
        {
            FullName = fullName.Trim(),
            Email = email.Trim(),
            EmailNormalized = normalizedEmail,
            PasswordHash = passwordHash,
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

        _auditLogger.Log(userId, "USER_REGISTER", email, AuditResult.Allowed, "WebRegistration");
        return newUser;
    }

    public bool VerifyRegistrationOtp(int userId, string otpCode) =>
        VerifyRegistrationOtpWithSetupToken(userId, otpCode).Verified;

    /// <summary>
    /// Verifies registration OTP, moves account to PendingApproval, and issues a single-use 7-day SetupTokenHash.
    /// </summary>
    public (bool Verified, string? RawSetupToken, DateTime? ExpiresAtUtc, User? User) VerifyRegistrationOtpWithSetupToken(int userId, string otpCode)
    {
        var user = _userRepository.GetById(userId);
        if (user == null) throw new FortressException("User account not found.");

        bool valid = _otpService.VerifyOtp(userId, OtpPurpose.REGISTER, otpCode);
        if (valid)
        {
            string rawSetupToken = CryptoHelper.GenerateSharingToken();
            byte[] setupTokenHash = CryptoHelper.ComputeSha256(rawSetupToken);
            DateTime expiresAt = DateTime.UtcNow.AddDays(7);

            _userRepository.UpdateStatus(userId, AccountStatus.PendingApproval.ToString());
            _userRepository.SetSetupToken(userId, setupTokenHash, expiresAt);
            _auditLogger.Log(userId, "EMAIL_VERIFIED_PENDING_APPROVAL", user.Email, AuditResult.Allowed);
            return (true, rawSetupToken, expiresAt, _userRepository.GetById(userId) ?? user);
        }

        return (false, null, null, null);
    }

    public (string Status, string? AssignedRoleName, bool HasValidSetupToken, bool NeedsOtpRecovery) GetRegistrationStatus(
        string? email,
        string? rawSetupToken)
    {
        User? target = null;
        if (!string.IsNullOrWhiteSpace(email))
        {
            target = _userRepository.GetByEmail(email);
        }
        else if (!string.IsNullOrWhiteSpace(rawSetupToken))
        {
            byte[] tokenHash = CryptoHelper.ComputeSha256(rawSetupToken.Trim());
            target = _userRepository.GetAll().FirstOrDefault(u =>
                u.SetupTokenHash != null
                && u.SetupTokenExpiresAt.HasValue
                && u.SetupTokenExpiresAt.Value > DateTime.UtcNow
                && CryptoHelper.ConstantTimeEquals(u.SetupTokenHash, tokenHash));
        }

        if (target == null)
            return ("NotFound", null, false, false);

        bool tokenMatches = false;
        if (!string.IsNullOrWhiteSpace(rawSetupToken)
            && target.SetupTokenHash != null
            && target.SetupTokenExpiresAt.HasValue
            && target.SetupTokenExpiresAt.Value > DateTime.UtcNow)
        {
            byte[] candidateHash = CryptoHelper.ComputeSha256(rawSetupToken.Trim());
            tokenMatches = CryptoHelper.ConstantTimeEquals(target.SetupTokenHash, candidateHash);
        }

        if (target.Status == AccountStatus.ApprovedPendingPassword)
        {
            string? roleName = tokenMatches ? RoleNames.FromRoleId(target.RoleId) : null;
            return (target.Status.ToString(), roleName, tokenMatches, !tokenMatches);
        }

        return (target.Status.ToString(), null, tokenMatches, false);
    }

    public async Task RequestApprovedSetupRecoveryOtpAsync(string email)
    {
        if (string.IsNullOrWhiteSpace(email))
            return;

        var user = _userRepository.GetByEmail(email);
        if (user != null
            && user.Status == AccountStatus.ApprovedPendingPassword
            && !user.IsLocked()
            && !user.IsExpired())
        {
            await _otpService.GenerateAndSendApprovedSetupRecoveryOtpAsync(user);
            _auditLogger.Log(user.UserId, "SETUP_RECOVERY_OTP_SENT", user.Email, AuditResult.Allowed);
        }
    }

    public (User User, string RawSetupToken, DateTime ExpiresAtUtc) VerifyApprovedSetupRecoveryOtp(string email, string otpCode)
    {
        if (string.IsNullOrWhiteSpace(email) || string.IsNullOrWhiteSpace(otpCode))
            throw new ArgumentException("Email and 6-digit verification code are required.");

        var user = _userRepository.GetByEmail(email);
        if (user == null || user.Status != AccountStatus.ApprovedPendingPassword)
            throw new AccessDeniedException("No approved pending account found for password setup recovery.");

        if (user.IsLocked())
            throw new AccountLockedException("Account is locked. Setup recovery denied.", user.UserId, user.ThreatScore);

        _otpService.VerifyOtp(user.UserId, OtpPurpose.REGISTER, otpCode);

        string rawSetupToken = CryptoHelper.GenerateSharingToken();
        byte[] setupTokenHash = CryptoHelper.ComputeSha256(rawSetupToken);
        DateTime expiresAt = DateTime.UtcNow.AddMinutes(15);
        _userRepository.SetSetupToken(user.UserId, setupTokenHash, expiresAt);

        _auditLogger.Log(user.UserId, "SETUP_RECOVERY_VERIFIED", user.Email, AuditResult.Allowed);
        return (_userRepository.GetById(user.UserId) ?? user, rawSetupToken, expiresAt);
    }

    public (User User, string RawSessionToken, UserSession Session) CompleteApprovedRegistration(
        string? email,
        string? rawSetupToken,
        string newPassword,
        string? deviceName = null,
        string? ipAddress = null)
    {
        if (string.IsNullOrWhiteSpace(rawSetupToken))
            throw new AccessDeniedException("Valid verified setup session is required. Please verify your email first.");

        PasswordResetHelper.ValidateNewPassword(newPassword);

        User? user = null;
        if (!string.IsNullOrWhiteSpace(email))
        {
            user = _userRepository.GetByEmail(email);
        }
        else
        {
            byte[] lookupHash = CryptoHelper.ComputeSha256(rawSetupToken.Trim());
            user = _userRepository.GetAll().FirstOrDefault(u =>
                u.SetupTokenHash != null && CryptoHelper.ConstantTimeEquals(u.SetupTokenHash, lookupHash));
        }

        if (user == null)
            throw new FortressException("Registration account not found.");

        if (user.Status == AccountStatus.PendingVerification)
            throw new FortressException("Please verify your email OTP before setting a password.");

        if (user.Status == AccountStatus.PendingApproval)
            throw new AccessDeniedException("Your registration is awaiting Super User approval and role assignment.");

        if (user.Status == AccountStatus.Rejected)
            throw new AccessDeniedException("Your registration request was declined by an administrator.");

        if (user.Status != AccountStatus.ApprovedPendingPassword)
            throw new FortressException("This account has already completed registration. Please sign in normally.");

        byte[] tokenHash = CryptoHelper.ComputeSha256(rawSetupToken.Trim());
        if (user.SetupTokenHash == null
            || !user.SetupTokenExpiresAt.HasValue
            || user.SetupTokenExpiresAt.Value <= DateTime.UtcNow
            || !CryptoHelper.ConstantTimeEquals(user.SetupTokenHash, tokenHash))
        {
            throw new AccessDeniedException("SETUP_TOKEN_EXPIRED: Your setup verification has expired or is invalid. Verify your email again to continue.");
        }

        var creds = CreateSaltedCredentials(newPassword);
        var activated = _userRepository.TryConsumeSetupTokenAndActivate(
            user.EmailNormalized,
            tokenHash,
            creds.PasswordHash,
            creds.Salt,
            DateTime.UtcNow);

        if (activated == null)
            throw new AccessDeniedException("SETUP_TOKEN_CONSUMED: Setup verification is expired or was already used.");

        _userRepository.UpdateLastLogin(activated.UserId);
        _userRepository.RecordLoginAttempt(activated.UserId, activated.Email, true, deviceName, ipAddress);

        var (rawSessionToken, session) = CreatePersistedSession(activated, deviceName);
        _auditLogger.Log(activated.UserId, "REGISTRATION_PASSWORD_SET", $"{activated.Email}|Role:{RoleNames.FromRoleId(activated.RoleId)}", AuditResult.Allowed, deviceName);
        return (activated, rawSessionToken, session);
    }

    public bool IsSuperUserBootstrapped() => _userRepository.GetSystemSuperUser() != null;

    /// <summary>
    /// One-time bootstrap creating the single protected Super User account with a unique System ID.
    /// </summary>
    public User BootstrapSuperUser(string fullName, string systemId, string password, string? notificationEmail = null)
    {
        if (IsSuperUserBootstrapped())
            throw new FortressException("DUPLICATE_BOOTSTRAP: Initial Super User has already been created.");

        if (string.IsNullOrWhiteSpace(fullName))
            throw new ArgumentException("Full name is required.", nameof(fullName));

        string cleanSystemId = NormalizeSystemId(systemId);
        ValidateNewPassword(password);

        string resolvedEmail = string.IsNullOrWhiteSpace(notificationEmail)
            ? $"{cleanSystemId.ToLowerInvariant()}@fortress.local"
            : notificationEmail.Trim();

        if (!resolvedEmail.Contains('@') || !resolvedEmail.Contains('.'))
            throw new ArgumentException("A valid email format is required for system notifications.", nameof(notificationEmail));

        string normalizedEmail = resolvedEmail.ToUpperInvariant();
        if (_userRepository.GetByEmail(normalizedEmail) != null)
            throw new FortressException("An account with that email already exists.");

        if (_userRepository.GetBySystemId(cleanSystemId) != null)
            throw new FortressException("That System ID is already in use.");

        var credentials = CreateSaltedCredentials(password);
        var superUser = new SuperUser
        {
            FullName = fullName.Trim(),
            Email = resolvedEmail,
            EmailNormalized = normalizedEmail,
            PasswordHash = credentials.PasswordHash,
            Salt = credentials.Salt,
            RoleId = (int)UserRole.SuperUser,
            Status = AccountStatus.Active,
            ThreatScore = 0,
            IsSystemAccount = true,
            SystemId = cleanSystemId,
            MustChangePassword = false,
            CreatedAt = DateTime.UtcNow
        };

        superUser.UserId = _userRepository.Insert(superUser);
        _auditLogger.Log(superUser.UserId, "SUPERUSER_BOOTSTRAP_CREATED", $"SystemId:{cleanSystemId}", AuditResult.Allowed);
        return superUser;
    }

    /// <summary>
    /// Option A: Authenticates the protected Super User by unique System ID and password (no email required).
    /// </summary>
    public (User User, string RawSessionToken, UserSession Session) LoginSuperUserBySystemId(
        string systemId,
        string password,
        string? deviceName = null,
        string? ipAddress = null)
    {
        if (string.IsNullOrWhiteSpace(systemId) || string.IsNullOrWhiteSpace(password))
            throw new ArgumentException("System ID and password are required.");

        string cleanSystemId = systemId.Trim();
        var user = _userRepository.GetBySystemId(cleanSystemId);
        if (user == null || !user.IsSystemAccount || user.RoleId != (int)UserRole.SuperUser)
        {
            _userRepository.RecordLoginAttempt(null, $"SYSTEM:{cleanSystemId}", false, deviceName, ipAddress);
            _auditLogger.Log(null, "LOGIN_FAILED_SYSTEM_ID", cleanSystemId, AuditResult.Denied, deviceName);
            throw new FortressException("Invalid System ID or password.");
        }

        if (user.Status != AccountStatus.Active)
        {
            _auditLogger.Log(user.UserId, "LOGIN_BLOCKED_SYSTEM_ID", cleanSystemId, AuditResult.Denied, deviceName);
            throw new AccessDeniedException($"Super User account status is {user.Status}.");
        }

        if (user.IsInCooldown())
        {
            _userRepository.RecordLoginAttempt(user.UserId, user.Email, false, deviceName, ipAddress);
            _auditLogger.Log(user.UserId, "LOGIN_BLOCKED_COOLDOWN", cleanSystemId, AuditResult.Denied, deviceName);
            throw new AccountLockedException(
                $"Too many failed password attempts. Try again after {user.LockoutExpiresAt:HH:mm:ss} UTC.",
                user.UserId, user.ThreatScore, user.LockoutExpiresAt);
        }

        if (user.LockoutExpiresAt.HasValue && user.LockoutExpiresAt.Value <= DateTime.UtcNow)
        {
            user.FailedLoginAttempts = 0;
            user.LockoutExpiresAt = null;
            _userRepository.UpdateFailedLoginState(user.UserId, 0, null);
        }

        if (!CryptoHelper.VerifyPassword(password, user.PasswordHash, user.Salt))
        {
            int maxAttempts = GetIntSetting("MAX_FAILED_LOGIN_ATTEMPTS", DefaultMaxFailedLogins);
            int cooldownMins = GetIntSetting("FAILED_LOGIN_COOLDOWN_MINUTES", DefaultCooldownMinutes);
            byte nextAttempts = (byte)Math.Min(255, user.FailedLoginAttempts + 1);
            DateTime? cooldownUntil = nextAttempts >= maxAttempts ? DateTime.UtcNow.AddMinutes(cooldownMins) : null;

            _userRepository.UpdateFailedLoginState(user.UserId, nextAttempts, cooldownUntil);
            _userRepository.RecordLoginAttempt(user.UserId, user.Email, false, deviceName, ipAddress);
            _auditLogger.Log(user.UserId, "LOGIN_FAILED_SYSTEM_ID", cleanSystemId, AuditResult.Denied, deviceName);

            if (cooldownUntil.HasValue)
            {
                throw new AccountLockedException(
                    $"Too many failed attempts. Wait {cooldownMins} minutes before retrying.",
                    user.UserId, user.ThreatScore, cooldownUntil);
            }

            throw new FortressException("Invalid System ID or password.");
        }

        _userRepository.UpdateFailedLoginState(user.UserId, 0, null);
        _userRepository.UpdateLastLogin(user.UserId);
        _userRepository.RecordLoginAttempt(user.UserId, user.Email, true, deviceName, ipAddress);

        var (rawToken, session) = CreatePersistedSession(user, deviceName);
        _auditLogger.Log(user.UserId, "LOGIN_SUCCESS_SYSTEM_ID", cleanSystemId, AuditResult.Allowed, deviceName);
        return (user, rawToken, session);
    }

    public User ChangeInitialSuperUserPassword(User actor, string currentPassword, string newPassword)
    {
        if (actor == null) throw new ArgumentNullException(nameof(actor));
        if (!actor.IsSystemAccount)
            throw new AccessDeniedException("Only the protected Super User can use initial system password rotation.");

        return ChangeRequiredPassword(actor, currentPassword, newPassword);
    }

    public User ChangeRequiredPassword(User actor, string currentPassword, string newPassword)
    {
        if (actor == null) throw new ArgumentNullException(nameof(actor));

        if (!actor.IsSystemAccount && actor.MustChangePassword && actor.TempPasswordExpiresAt.HasValue && actor.TempPasswordExpiresAt.Value <= DateTime.UtcNow)
            throw new AccessDeniedException("TEMP_PASSWORD_EXPIRED: Your temporary password has expired. Ask your Super User to issue a new one.");

        if (string.IsNullOrWhiteSpace(currentPassword) || !CryptoHelper.VerifyPassword(currentPassword, actor.PasswordHash, actor.Salt))
            throw new FortressException("Current password is incorrect.");

        ValidateNewPassword(newPassword);
        if (string.Equals(currentPassword, newPassword, StringComparison.Ordinal))
            throw new ArgumentException("New password must differ from the temporary initial password.");

        bool wasRequired = actor.MustChangePassword;
        var credentials = CreateSaltedCredentials(newPassword);
        _userRepository.UpdatePassword(actor.UserId, credentials.PasswordHash, credentials.Salt);
        _userRepository.UpdateTemporaryPasswordState(actor.UserId, false, null);
        actor.MustChangePassword = false;
        actor.TempPasswordExpiresAt = null;

        string actionName = actor.IsSystemAccount
            ? (wasRequired ? "SUPERUSER_INITIAL_PASSWORD_CHANGED" : "SUPERUSER_PASSWORD_CHANGED")
            : (wasRequired ? "REQUIRED_TEMP_PASSWORD_CHANGED" : "USER_PASSWORD_CHANGED");
        _auditLogger.Log(actor.UserId, actionName, actor.SystemId ?? actor.Email, AuditResult.Allowed);
        return _userRepository.GetById(actor.UserId) ?? actor;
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

        if (user.IsSystemAccount)
        {
            _auditLogger.Log(user.UserId, "LOGIN_BLOCKED_USE_SYSTEM_ID", email, AuditResult.Denied, deviceName);
            throw new AccessDeniedException("Super User must sign in via the Super User (System ID) login screen.");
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

        if (user.Status == AccountStatus.PendingApproval)
        {
            _auditLogger.Log(user.UserId, "LOGIN_BLOCKED_PENDING_APPROVAL", email, AuditResult.Denied, deviceName);
            throw new AccessDeniedException("Email verified. Your account is waiting for Super User approval and role assignment.");
        }

        if (user.Status == AccountStatus.ApprovedPendingPassword)
        {
            _auditLogger.Log(user.UserId, "LOGIN_BLOCKED_PASSWORD_NOT_SET", email, AuditResult.Denied, deviceName);
            throw new AccessDeniedException("Your registration is approved. Open 'Complete Registration / Set Password' to set your permanent password.");
        }

        if (user.MustChangePassword && user.TempPasswordExpiresAt.HasValue && user.TempPasswordExpiresAt.Value <= DateTime.UtcNow)
        {
            _auditLogger.Log(user.UserId, "LOGIN_BLOCKED_TEMP_PASSWORD_EXPIRED", email, AuditResult.Denied, deviceName);
            throw new AccessDeniedException("TEMP_PASSWORD_EXPIRED: Your temporary password has expired. Please contact your Super User.");
        }

        if (user.Status == AccountStatus.Rejected)
        {
            _auditLogger.Log(user.UserId, "LOGIN_BLOCKED_REJECTED", email, AuditResult.Denied, deviceName);
            throw new AccessDeniedException("Your registration request was declined by an administrator.");
        }

        if (user.Status is AccountStatus.Frozen or AccountStatus.Disabled)
        {
            _auditLogger.Log(user.UserId, "LOGIN_BLOCKED_STATUS", $"{email}|{user.Status}", AuditResult.Denied, deviceName);
            throw new AccessDeniedException($"Account is {user.Status}. Contact administrator.");
        }

        if (user.IsExpired())
        {
            _userRepository.UpdateStatus(user.UserId, AccountStatus.Expired.ToString());
            _auditLogger.Log(user.UserId, "LOGIN_BLOCKED_EXPIRED", email, AuditResult.Denied, deviceName);
            throw new FortressException("Temporary guest account has expired.");
        }

        // Verify password using Module 02 constant-time PBKDF2 helper
        bool passwordValid = AuthenticationWorkflow.VerifyPassword(password, user.PasswordHash, user.Salt);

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
        if (ThreatDetector.IsUnusualHour(utcNow))
        {
            _threatEngine.RecordEvent(user.UserId, "UNUSUAL_HOUR", $"Login at hour {utcNow.Hour} UTC");
        }

        // Check if user is logging in from a new device (after already having prior successful logins)
        if (ThreatDetector.IsUnrecognizedDevice(_db, user.UserId, deviceName))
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
        if (user.Status != AccountStatus.Active || user.IsExpired())
            throw new AccessDeniedException($"Account is {user.Status} and cannot establish a session.");

        if (user.MustChangePassword && user.TempPasswordExpiresAt.HasValue && user.TempPasswordExpiresAt.Value <= DateTime.UtcNow)
            throw new AccessDeniedException("TEMP_PASSWORD_EXPIRED: Your temporary password has expired. Please contact your Super User.");

        try
        {
            bool valid = _otpService.VerifyOtp(userId, OtpPurpose.LOGIN, otpCode);
            if (valid)
            {
                _userRepository.UpdateFailedLoginState(user.UserId, 0, null);
                _userRepository.UpdateLastLogin(user.UserId);
                _userRepository.RecordLoginAttempt(user.UserId, user.Email, true, deviceName, ipAddress);

                var (rawToken, session) = CreatePersistedSession(user, deviceName);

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
        if (user == null)
            return;

        if (user.IsSystemAccount)
        {
            _auditLogger.Log(user.UserId, "PASSWORD_RESET_BLOCKED_SYSTEM_ACCOUNT", email, AuditResult.Denied);
            return;
        }

        if (user.Status == AccountStatus.Active && !user.IsLocked() && !user.IsExpired())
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
        var user = _userRepository.GetByEmail(email);
        if (user == null) throw new FortressException("User not found.");

        if (user.IsSystemAccount)
        {
            _auditLogger.Log(user.UserId, "PASSWORD_RESET_BLOCKED_SYSTEM_ACCOUNT", email, AuditResult.Denied);
            throw new AccessDeniedException("Super User password cannot be reset via Email OTP. Rotate your password inside Settings or use authorized host recovery.");
        }

        PasswordResetHelper.ValidateNewPassword(newPassword);

        _otpService.VerifyOtp(user.UserId, OtpPurpose.RESET, otpCode);

        var credentials = PasswordResetHelper.CreateSaltedCredentials(newPassword);

        user.PasswordHash = credentials.PasswordHash;
        user.Salt = credentials.Salt;
        _userRepository.UpdatePassword(user.UserId, credentials.PasswordHash, credentials.Salt);
        _userRepository.UpdateFailedLoginState(user.UserId, 0, null);
        _sessionRepository?.RevokeAllForUser(user.UserId);

        _auditLogger.Log(user.UserId, "PASSWORD_RESET_COMPLETED", email, AuditResult.Allowed);
    }

    private (string RawToken, UserSession Session) CreatePersistedSession(User user, string? deviceName)
    {
        string rawToken = CryptoHelper.GenerateSharingToken();
        byte[] tokenHash = CryptoHelper.ComputeSha256(rawToken);
        var session = new UserSession
        {
            SessionId = Guid.NewGuid(),
            UserId = user.UserId,
            SessionTokenHash = tokenHash,
            DeviceName = string.IsNullOrWhiteSpace(deviceName) ? "WebBrowser" : deviceName.Trim(),
            CreatedAt = DateTime.UtcNow,
            ExpiresAt = DateTime.UtcNow.AddHours(DefaultSessionHours),
            LastActivityAt = DateTime.UtcNow,
            IsRevoked = false
        };

        if (_sessionRepository != null)
            _sessionRepository.CreateSession(session);
        else
            SessionManager.Instance.SetSession(user, session.SessionId);

        return (rawToken, session);
    }

    private static string NormalizeSystemId(string systemId)
    {
        if (string.IsNullOrWhiteSpace(systemId))
            throw new ArgumentException("System ID is required.", nameof(systemId));

        string trimmed = systemId.Trim();
        if (trimmed.Length < 4 || trimmed.Length > 64)
            throw new ArgumentException("System ID must be between 4 and 64 characters.", nameof(systemId));

        foreach (char c in trimmed)
        {
            if (!(char.IsLetterOrDigit(c) || c == '-' || c == '_'))
                throw new ArgumentException("System ID can only contain letters, digits, hyphens, and underscores.", nameof(systemId));
        }

        return trimmed.ToUpperInvariant();
    }

    private static void ValidateNewPassword(string password) =>
        PasswordResetHelper.ValidateNewPassword(password);

    private static PasswordCredentialPair CreateSaltedCredentials(string password) =>
        PasswordResetHelper.CreateSaltedCredentials(password);

    private int GetIntSetting(string key, int fallback)
    {
        var setting = _settingRepository?.GetByKey(key);
        return SystemConfigurationPolicy.ParsePositiveInt(setting?.SettingValue, fallback);
    }
}
