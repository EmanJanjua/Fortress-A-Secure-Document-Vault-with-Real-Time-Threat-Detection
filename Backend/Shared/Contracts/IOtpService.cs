using Fortress.Shared.Enums;

namespace Fortress.Shared.Contracts;

public interface IOtpService
{
    Task<string> GenerateAndSendOtpAsync(IUserPrincipal user, OtpPurpose purpose, string? destinationEmail = null);
    bool VerifyOtp(int userId, OtpPurpose purpose, string rawOtpCode);
    bool CanResendOtp(int userId, OtpPurpose purpose);
}
