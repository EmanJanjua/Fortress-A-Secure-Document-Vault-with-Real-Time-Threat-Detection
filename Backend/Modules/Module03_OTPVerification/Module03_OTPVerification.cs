using Fortress.Shared.Contracts;
using Fortress.Shared.Enums;
using Fortress.Shared.Exceptions;
using Fortress.Shared.Utilities;

namespace Fortress.Modules.Module03_OTPVerification;

/// <summary>
/// Basic OOP container holding a newly generated OTP code and its salted SHA-256 hash.
/// </summary>
public class GeneratedOtpPayload
{
    public string RawCode { get; set; } = string.Empty;
    public byte[] Salt { get; set; } = Array.Empty<byte>();
    public byte[] CodeHash { get; set; } = Array.Empty<byte>();
    public DateTime ExpiresAtUtc { get; set; }
}

/// <summary>
/// Module 03: Basic OOP rules and helpers for OTP generation, cooldown checks,
/// expiry validation, attempt limits, and constant-time verification.
/// </summary>
public static class OtpVerificationRules
{
    public static GeneratedOtpPayload CreateOtp(int expiryMinutes)
    {
        if (expiryMinutes <= 0)
            expiryMinutes = 5;

        string rawOtp = CryptoHelper.GenerateSecureOtp();
        byte[] salt = CryptoHelper.GenerateSalt(32);
        byte[] codeHash = CryptoHelper.HashOtp(rawOtp, salt);

        return new GeneratedOtpPayload
        {
            RawCode = rawOtp,
            Salt = salt,
            CodeHash = codeHash,
            ExpiresAtUtc = DateTime.UtcNow.AddMinutes(expiryMinutes)
        };
    }

    public static void EnsureUserEligibleForOtp(IUserPrincipal user, OtpPurpose purpose)
    {
        if (user == null)
            throw new ArgumentNullException(nameof(user));

        if (user.IsLocked() || user.Status == AccountStatus.Locked)
            throw new AccountLockedException("Account is locked. OTP generation denied.", user.UserId, user.ThreatScore);

        if (user.Status is AccountStatus.Frozen or AccountStatus.Disabled)
            throw new AccessDeniedException($"Account is {user.Status}. OTP generation denied.");

        if (user.IsExpired() || user.Status == AccountStatus.Expired)
            throw new AccessDeniedException("Account has expired. OTP generation denied.");

        if (purpose == OtpPurpose.REGISTER && user.Status != AccountStatus.PendingVerification)
            throw new FortressException("Registration OTP is only available for pending accounts.");

        if (purpose != OtpPurpose.REGISTER && user.Status == AccountStatus.PendingVerification)
            throw new FortressException("Account email verification is required before requesting this OTP.");

        if (purpose != OtpPurpose.REGISTER && user.Status != AccountStatus.Active)
            throw new AccessDeniedException($"Account status is {user.Status}. Complete registration and approval before requesting this OTP.");
    }

    public static void EnsureUserEligibleForApprovedSetupRecovery(IUserPrincipal user)
    {
        if (user == null)
            throw new ArgumentNullException(nameof(user));

        if (user.IsLocked() || user.Status == AccountStatus.Locked)
            throw new AccountLockedException("Account is locked. Setup verification denied.", user.UserId, user.ThreatScore);

        if (user.IsExpired() || user.Status == AccountStatus.Expired)
            throw new AccessDeniedException("Account has expired. Setup verification denied.");

        if (user.Status != AccountStatus.ApprovedPendingPassword)
            throw new FortressException("Email recovery verification is only available for approved accounts awaiting password setup.");
    }

    public static bool CanSendAgain(DateTime? lastSentAtUtc, int recentResendCount, int cooldownSeconds, int maxResendsPerHour)
    {
        if (lastSentAtUtc.HasValue)
        {
            double secondsSinceLast = (DateTime.UtcNow - lastSentAtUtc.Value).TotalSeconds;
            if (secondsSinceLast < cooldownSeconds)
                return false;
        }

        return recentResendCount < maxResendsPerHour;
    }

    public static bool VerifyCodeHash(string rawOtpCode, byte[] storedSalt, byte[] storedHash)
    {
        if (string.IsNullOrWhiteSpace(rawOtpCode))
            return false;

        byte[] providedHash = CryptoHelper.HashOtp(rawOtpCode.Trim(), storedSalt);
        return CryptoHelper.ConstantTimeEquals(providedHash, storedHash);
    }
}
