using Fortress.Shared.Enums;
using Microsoft.Data.SqlClient;

namespace Fortress.Shared.Contracts;

public interface IOtpService
{
    Task<string> GenerateAndSendOtpAsync(IUserPrincipal user, OtpPurpose purpose, string? destinationEmail = null);
    bool VerifyOtp(int userId, OtpPurpose purpose, string rawOtpCode);
    bool CanResendOtp(int userId, OtpPurpose purpose);

    Task<string> GenerateAndSendApprovedSetupRecoveryOtpAsync(IUserPrincipal user) =>
        GenerateAndSendOtpAsync(user, OtpPurpose.REGISTER);
}

public interface ITransactionalAuditLogger
{
    void AppendEntriesOnTransaction(
        SqlConnection connection,
        SqlTransaction transaction,
        IReadOnlyList<(int? UserId, string Action, string? Resource, AuditResult Result, string? IpOrDevice, bool IsOverride)> entries);
}
