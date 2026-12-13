using System.Collections.Concurrent;
using Fortress.Core.Interfaces;
using Fortress.Core.Models.Domain;
using Fortress.Services.Email;
using Fortress.Shared.Contracts;
using Fortress.Shared.Enums;
using Fortress.Shared.Exceptions;
using Fortress.Shared.Utilities;

namespace Fortress.Services.Otp;

public class OtpService : IOtpService
{
    private readonly IOtpRepository _otpRepository;
    private readonly IEmailSender _emailSender;
    private readonly ISystemSettingRepository? _settingRepository;
    private readonly INotificationRepository? _notificationRepository;
    private readonly IAuditLogger? _auditLogger;
    private readonly bool _allowAnyCodeInDev;

    private static readonly ConcurrentDictionary<string, SemaphoreSlim> UserPurposeLocks = new(StringComparer.Ordinal);

    private const int DefaultOtpExpiryMinutes = 5;
    private const int DefaultMaxAttempts = 3;
    private const int DefaultResendCooldownSeconds = 60;
    private const int MaxResendsPerHour = 3;

    public OtpService(
        IOtpRepository otpRepository,
        IEmailSender emailSender,
        ISystemSettingRepository? settingRepository = null,
        INotificationRepository? notificationRepository = null,
        IAuditLogger? auditLogger = null,
        bool allowAnyCodeInDev = false)
    {
        _otpRepository = otpRepository ?? throw new ArgumentNullException(nameof(otpRepository));
        _emailSender = emailSender ?? throw new ArgumentNullException(nameof(emailSender));
        _settingRepository = settingRepository;
        _notificationRepository = notificationRepository;
        _auditLogger = auditLogger;
        _allowAnyCodeInDev = allowAnyCodeInDev;
    }

    public async Task<string> GenerateAndSendOtpAsync(IUserPrincipal user, OtpPurpose purpose, string? destinationEmail = null)
    {
        if (user == null) throw new ArgumentNullException(nameof(user));

        EnsureUserEligibleForOtp(user, purpose);

        string targetEmail = EmailSecurityHelper.ValidateAndNormalizeEmail(
            !string.IsNullOrWhiteSpace(destinationEmail) ? destinationEmail : user.Email,
            nameof(destinationEmail));

        string lockKey = $"{user.UserId}:{purpose}";
        var gate = UserPurposeLocks.GetOrAdd(lockKey, _ => new SemaphoreSlim(1, 1));
        await gate.WaitAsync();
        try
        {
            int cooldownSeconds = GetIntSetting("OTP_RESEND_COOLDOWN", DefaultResendCooldownSeconds);
            int expiryMinutes = GetIntSetting("OTP_EXPIRY_MINUTES", DefaultOtpExpiryMinutes);

            var activeOtp = _otpRepository.GetActiveOtp(user.UserId, purpose.ToString());
            int recentCount = _otpRepository.GetRecentResendCount(user.UserId, purpose.ToString(), TimeSpan.FromHours(1));

            if (!_allowAnyCodeInDev && !CanSendAgain(activeOtp?.LastSentAt, recentCount, cooldownSeconds))
            {
                _auditLogger?.Log(user.UserId, "OTP_RESEND_RATE_LIMITED", $"Purpose:{purpose}", AuditResult.Denied);
                throw new FortressException($"OTP resend cooldown active or hourly limit ({MaxResendsPerHour}/hour) exceeded. Please wait.");
            }

            string rawOtp = CryptoHelper.GenerateSecureOtp();
            byte[] otpSalt = CryptoHelper.GenerateSalt(32);
            byte[] codeHash = CryptoHelper.HashOtp(rawOtp, otpSalt);
            int validExpiry = expiryMinutes > 0 ? expiryMinutes : DefaultOtpExpiryMinutes;

            var otpRecord = new OtpCode
            {
                UserId = user.UserId,
                CodeHash = codeHash,
                Salt = otpSalt,
                Purpose = purpose,
                ExpiresAt = DateTime.UtcNow.AddMinutes(validExpiry),
                Attempts = 0,
                ResendCount = Math.Clamp(recentCount, 0, 3),
                LastSentAt = DateTime.UtcNow,
                IsUsed = false,
                CreatedAt = DateTime.UtcNow
            };

            _otpRepository.SaveOtp(otpRecord);

            if (_allowAnyCodeInDev)
            {
                _auditLogger?.Log(user.UserId, "OTP_PREVIEW_ISSUED", $"Purpose:{purpose}", AuditResult.Allowed);
                return rawOtp;
            }

            int? notifId = _notificationRepository?.Insert(new EmailNotification
            {
                UserId = user.UserId,
                Email = targetEmail,
                NotificationType = $"OTP_{purpose}",
                Subject = $"Fortress Security Verification Code ({purpose})",
                Status = "Pending"
            });

            string idempotencyKey = $"otp:{otpRecord.OtpId}:{otpRecord.ResendCount}";
            EmailSendResult sendResult;
            try
            {
                if (_emailSender is IRichEmailSender richSender)
                {
                    sendResult = await richSender.SendOtpEmailWithResultAsync(
                        targetEmail, user.FullName, rawOtp, purpose.ToString(), idempotencyKey);
                }
                else
                {
                    await _emailSender.SendOtpEmailAsync(targetEmail, user.FullName, rawOtp, purpose.ToString());
                    sendResult = new EmailSendResult(true);
                }
            }
            catch (Exception ex)
            {
                sendResult = new EmailSendResult(false, null, EmailSecurityHelper.TruncateError(ex.Message));
            }

            if (notifId.HasValue)
            {
                _notificationRepository!.UpdateStatus(
                    notifId.Value,
                    sendResult.Succeeded ? "Sent" : "Failed",
                    sendResult.Succeeded ? DateTime.UtcNow : null,
                    sendResult.ErrorMessage);
            }

            if (sendResult.Succeeded)
            {
                string action = recentCount > 0 ? "OTP_RESEND" : "OTP_SENT";
                _auditLogger?.Log(user.UserId, action, $"Purpose:{purpose}", AuditResult.Allowed);
            }
            else
            {
                _auditLogger?.Log(user.UserId, "EMAIL_DELIVERY_FAILED", $"Purpose:{purpose}|{sendResult.ErrorMessage}", AuditResult.Denied);
            }

            return rawOtp;
        }
        finally
        {
            gate.Release();
        }
    }

    public bool VerifyOtp(int userId, OtpPurpose purpose, string rawOtpCode)
    {
        if (string.IsNullOrWhiteSpace(rawOtpCode))
            throw new OtpInvalidException("OTP code cannot be blank.");

        int maxAttempts = Math.Clamp(GetIntSetting("OTP_MAX_ATTEMPTS", DefaultMaxAttempts), 1, 3);

        var activeOtp = _otpRepository.GetActiveOtp(userId, purpose.ToString());

        if (_allowAnyCodeInDev)
        {
            if (activeOtp != null && !activeOtp.IsUsed && activeOtp.ExpiresAt > DateTime.UtcNow)
            {
                _otpRepository.TryMarkOtpUsed(activeOtp.OtpId, maxAttempts);
            }

            return true;
        }

        if (activeOtp == null)
            throw new OtpInvalidException("No pending OTP found for this operation.");

        if (activeOtp.IsUsed)
            throw new OtpInvalidException("This OTP has already been used and cannot be reused.");

        if (activeOtp.ExpiresAt <= DateTime.UtcNow)
            throw new OtpExpiredException("This OTP has expired. Please request a new code.");

        if (activeOtp.Attempts >= maxAttempts)
            throw new OtpInvalidException("Maximum verification attempts exceeded. Code has been invalidated.");

        if (VerifyCodeHash(rawOtpCode, activeOtp.Salt, activeOtp.CodeHash))
        {
            if (!_otpRepository.TryMarkOtpUsed(activeOtp.OtpId, maxAttempts))
                throw new OtpInvalidException("This OTP has already been used or expired.");

            return true;
        }

        _otpRepository.IncrementAttempts(activeOtp.OtpId);
        int remaining = Math.Max(0, maxAttempts - (activeOtp.Attempts + 1));
        throw new OtpInvalidException($"Incorrect OTP code. {remaining} attempt(s) remaining.", remaining);
    }

    public bool CanResendOtp(int userId, OtpPurpose purpose)
    {
        int cooldownSeconds = GetIntSetting("OTP_RESEND_COOLDOWN", DefaultResendCooldownSeconds);
        var activeOtp = _otpRepository.GetActiveOtp(userId, purpose.ToString());
        int recentCount = _otpRepository.GetRecentResendCount(userId, purpose.ToString(), TimeSpan.FromHours(1));
        return CanSendAgain(activeOtp?.LastSentAt, recentCount, cooldownSeconds);
    }

    private int GetIntSetting(string key, int fallback)
    {
        var setting = _settingRepository?.GetByKey(key);
        return int.TryParse(setting?.SettingValue?.Trim(), out int parsed) && parsed > 0 ? parsed : fallback;
    }

    private static void EnsureUserEligibleForOtp(IUserPrincipal user, OtpPurpose purpose)
    {
        if (user.IsLocked() || user.Status == AccountStatus.Locked)
            throw new AccountLockedException("Account is locked. OTP generation denied.", user.UserId, user.ThreatScore);
        if (user.Status is AccountStatus.Frozen or AccountStatus.Disabled)
            throw new AccessDeniedException($"Account is {user.Status}. OTP generation denied.");
        if (user.IsExpired() || user.Status == AccountStatus.Expired)
            throw new AccessDeniedException("Account has expired. OTP generation denied.");
        if (purpose == OtpPurpose.REGISTER && user.Status != AccountStatus.PendingVerification)
            throw new FortressException("Registration OTP is only available for pending accounts.");
        if (purpose is OtpPurpose.LOGIN or OtpPurpose.SENSITIVE_ACTION && user.Status == AccountStatus.PendingVerification)
            throw new FortressException("Account email verification is required before requesting this OTP.");
    }

    private static bool CanSendAgain(DateTime? lastSentAtUtc, int recentResendCount, int cooldownSeconds)
    {
        if (lastSentAtUtc.HasValue && (DateTime.UtcNow - lastSentAtUtc.Value).TotalSeconds < cooldownSeconds)
            return false;
        return recentResendCount < MaxResendsPerHour;
    }

    private static bool VerifyCodeHash(string rawOtpCode, byte[] storedSalt, byte[] storedHash)
    {
        if (string.IsNullOrWhiteSpace(rawOtpCode))
            return false;
        byte[] providedHash = CryptoHelper.HashOtp(rawOtpCode.Trim(), storedSalt);
        return CryptoHelper.ConstantTimeEquals(providedHash, storedHash);
    }
}
