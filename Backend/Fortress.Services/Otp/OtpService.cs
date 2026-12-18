using System.Collections.Concurrent;
using Fortress.Core.Interfaces;
using Fortress.Core.Models.Domain;
using Fortress.Modules.Module03_OTPVerification;
using Fortress.Modules.Module17_SystemConfiguration;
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

    public Task<string> GenerateAndSendOtpAsync(IUserPrincipal user, OtpPurpose purpose, string? destinationEmail = null)
    {
        if (user == null) throw new ArgumentNullException(nameof(user));
        OtpVerificationRules.EnsureUserEligibleForOtp(user, purpose);
        return GenerateAndSendCoreAsync(user, purpose, destinationEmail);
    }

    public Task<string> GenerateAndSendApprovedSetupRecoveryOtpAsync(IUserPrincipal user)
    {
        if (user == null) throw new ArgumentNullException(nameof(user));
        OtpVerificationRules.EnsureUserEligibleForApprovedSetupRecovery(user);
        return GenerateAndSendCoreAsync(user, OtpPurpose.REGISTER, null);
    }

    private async Task<string> GenerateAndSendCoreAsync(IUserPrincipal user, OtpPurpose purpose, string? destinationEmail)
    {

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

            if (!_allowAnyCodeInDev && !OtpVerificationRules.CanSendAgain(activeOtp?.LastSentAt, recentCount, cooldownSeconds, MaxResendsPerHour))
            {
                _auditLogger?.Log(user.UserId, "OTP_RESEND_RATE_LIMITED", $"Purpose:{purpose}", AuditResult.Denied);
                throw new FortressException($"OTP resend cooldown active or hourly limit ({MaxResendsPerHour}/hour) exceeded. Please wait.");
            }

            var generated = OtpVerificationRules.CreateOtp(expiryMinutes);
            string rawOtp = generated.RawCode;

            var otpRecord = new OtpCode
            {
                UserId = user.UserId,
                CodeHash = generated.CodeHash,
                Salt = generated.Salt,
                Purpose = purpose,
                ExpiresAt = generated.ExpiresAtUtc,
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
                _otpRepository.MarkOtpUsed(otpRecord.OtpId);
                _auditLogger?.Log(user.UserId, "EMAIL_DELIVERY_FAILED", $"Purpose:{purpose}|{sendResult.ErrorMessage}", AuditResult.Denied);
                throw new FortressException("Verification email could not be sent. Please try again later.");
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

        if (OtpVerificationRules.VerifyCodeHash(rawOtpCode, activeOtp.Salt, activeOtp.CodeHash))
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
        return OtpVerificationRules.CanSendAgain(activeOtp?.LastSentAt, recentCount, cooldownSeconds, MaxResendsPerHour);
    }

    private int GetIntSetting(string key, int fallback)
    {
        var setting = _settingRepository?.GetByKey(key);
        return SystemConfigurationPolicy.ParsePositiveInt(setting?.SettingValue, fallback);
    }
}