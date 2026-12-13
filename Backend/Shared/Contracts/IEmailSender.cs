namespace Fortress.Shared.Contracts;

public record EmailSendResult(bool Succeeded, string? ProviderMessageId = null, string? ErrorMessage = null);

public interface IEmailSender
{
    Task SendEmailAsync(string toEmail, string subject, string body, bool isHtml = false);
    Task SendOtpEmailAsync(string toEmail, string fullName, string otpCode, string purpose);
    Task SendSecurityAlertAsync(string toEmail, string adminName, string targetUserEmail, string alertReason, int threatScore);
}

public interface IRichEmailSender : IEmailSender
{
    Task<EmailSendResult> SendEmailWithResultAsync(
        string toEmail,
        string subject,
        string body,
        bool isHtml = false,
        string? idempotencyKey = null,
        CancellationToken cancellationToken = default);

    Task<EmailSendResult> SendOtpEmailWithResultAsync(
        string toEmail,
        string fullName,
        string otpCode,
        string purpose,
        string? idempotencyKey = null,
        CancellationToken cancellationToken = default);

    Task<EmailSendResult> SendSecurityAlertWithResultAsync(
        string toEmail,
        string adminName,
        string targetUserEmail,
        string alertReason,
        int threatScore,
        string? idempotencyKey = null,
        CancellationToken cancellationToken = default);
}
