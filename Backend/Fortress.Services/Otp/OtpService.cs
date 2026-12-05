using Fortress.Shared.Database;
using Fortress.Shared.Models;
using Fortress.Modules.Module01_UserRoleManagement;
using Fortress.Core.Interfaces;
using Fortress.Core.Models.Domain;
using Fortress.Shared.Contracts;
using Fortress.Shared.Enums;
using Fortress.Shared.Exceptions;
using Fortress.Shared.Utilities;

namespace Fortress.Services.Otp;

public class OtpService : IOtpService
{
    private readonly IOtpRepository _otpRepository;
    private readonly IEmailSender _emailSender;

    private const int OtpExpiryMinutes = 5;
    private const int MaxAttempts = 3;
    private const int ResendCooldownSeconds = 60;
    private const int MaxResendsPerHour = 3;

    public OtpService(IOtpRepository otpRepository, IEmailSender emailSender)
    {
        _otpRepository = otpRepository ?? throw new ArgumentNullException(nameof(otpRepository));
        _emailSender = emailSender ?? throw new ArgumentNullException(nameof(emailSender));
    }

    public async Task<string> GenerateAndSendOtpAsync(IUserPrincipal user, OtpPurpose purpose, string? destinationEmail = null)
    {
        if (user == null) throw new ArgumentNullException(nameof(user));

        string targetEmail = !string.IsNullOrWhiteSpace(destinationEmail) ? destinationEmail : user.Email;

        // 1. Verify resend rate limits
        if (!CanResendOtp(user.UserId, purpose))
        {
            throw new FortressException($"OTP resend cooldown active or hourly limit ({MaxResendsPerHour}/hour) exceeded. Please wait.");
        }

        // 2. Generate 6-digit cryptographically secure OTP & 32-byte salt
        string rawOtp = CryptoHelper.GenerateSecureOtp();
        byte[] salt = CryptoHelper.GenerateSalt(32);
        byte[] codeHash = CryptoHelper.HashOtp(rawOtp, salt);

        // 3. Persist hashed OTP record in database
        var otpRecord = new OtpCode
        {
            UserId = user.UserId,
            CodeHash = codeHash,
            Salt = salt,
            Purpose = purpose,
            ExpiresAt = DateTime.UtcNow.AddMinutes(OtpExpiryMinutes),
            Attempts = 0,
            ResendCount = 0,
            LastSentAt = DateTime.UtcNow,
            IsUsed = false,
            CreatedAt = DateTime.UtcNow
        };

        _otpRepository.SaveOtp(otpRecord);

        // 4. Dispatch OTP code via Email Sender
        await _emailSender.SendOtpEmailAsync(targetEmail, user.FullName, rawOtp, purpose.ToString());

        return rawOtp;
    }

    public bool VerifyOtp(int userId, OtpPurpose purpose, string rawOtpCode)
    {
        if (string.IsNullOrWhiteSpace(rawOtpCode))
            throw new OtpInvalidException("OTP code cannot be blank.");

        var activeOtp = _otpRepository.GetActiveOtp(userId, purpose.ToString());
        if (activeOtp == null)
            throw new OtpInvalidException("No pending OTP found for this operation.");

        if (activeOtp.IsUsed)
            throw new OtpInvalidException("This OTP has already been used and cannot be reused.");

        if (activeOtp.ExpiresAt <= DateTime.UtcNow)
            throw new OtpExpiredException("This OTP has expired. Please request a new code.");

        if (activeOtp.Attempts >= MaxAttempts)
            throw new OtpInvalidException("Maximum verification attempts exceeded. Code has been invalidated.");

        // Compute hash of provided code with stored salt
        byte[] providedHash = CryptoHelper.HashOtp(rawOtpCode.Trim(), activeOtp.Salt);

        if (CryptoHelper.ConstantTimeEquals(providedHash, activeOtp.CodeHash))
        {
            _otpRepository.MarkOtpUsed(activeOtp.OtpId);
            return true;
        }

        // Increment invalid attempt count
        _otpRepository.IncrementAttempts(activeOtp.OtpId);
        int remaining = MaxAttempts - (activeOtp.Attempts + 1);
        throw new OtpInvalidException($"Incorrect OTP code. {remaining} attempt(s) remaining.", remaining);
    }

    public bool CanResendOtp(int userId, OtpPurpose purpose)
    {
        var activeOtp = _otpRepository.GetActiveOtp(userId, purpose.ToString());
        if (activeOtp != null)
        {
            var secondsSinceLast = (DateTime.UtcNow - activeOtp.LastSentAt).TotalSeconds;
            if (secondsSinceLast < ResendCooldownSeconds)
                return false;
        }

        int hourlyResends = _otpRepository.GetRecentResendCount(userId, purpose.ToString(), TimeSpan.FromHours(1));
        return hourlyResends < MaxResendsPerHour;
    }
}
