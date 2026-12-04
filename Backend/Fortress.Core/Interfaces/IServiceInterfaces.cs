using Fortress.Core.Enums;
using Fortress.Core.Models.Domain;
using Fortress.Core.Models.Domain.Users;

namespace Fortress.Core.Interfaces;

public interface IAccessGuard
{
    /// <summary>
    /// Evaluates the 9-stage authorization pipeline and logs every decision to AuditLog.
    /// </summary>
    bool Check(User user, string permissionCode, string? resource = null, object? context = null);
}

public interface IOtpService
{
    Task<string> GenerateAndSendOtpAsync(User user, OtpPurpose purpose, string? destinationEmail = null);
    bool VerifyOtp(int userId, OtpPurpose purpose, string rawOtpCode);
    bool CanResendOtp(int userId, OtpPurpose purpose);
}

public interface IEmailSender
{
    Task SendEmailAsync(string toEmail, string subject, string body, bool isHtml = false);
    Task SendOtpEmailAsync(string toEmail, string fullName, string otpCode, string purpose);
    Task SendSecurityAlertAsync(string toEmail, string adminName, string targetUserEmail, string alertReason, int threatScore);
}

public interface IThreatEngine
{
    void RecordEvent(int userId, string eventType, string? description = null);
    int CalculateThreatScore(int userId);
    void ApplyDecay(int userId, int points = 5);
    ThreatLevel GetThreatLevel(int threatScore);
}

public interface IAuditLogger
{
    void Log(int? userId, string action, string? resource, AuditResult result, string? ipOrDevice = null, bool isOverride = false);
    IReadOnlyList<AuditEntry> GetRecentLogs(int count = 100);
}

public interface IAuditVerifier
{
    /// <summary>
    /// Cryptographically re-computes the entire audit hash chain to detect tampering.
    /// Returns (IsValid, TamperedLogId, Message).
    /// </summary>
    (bool IsValid, long? TamperedLogId, string Message) VerifyChain();
}
