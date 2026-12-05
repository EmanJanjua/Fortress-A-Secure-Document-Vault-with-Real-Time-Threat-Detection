namespace Fortress.Shared.Contracts;

public interface IEmailSender
{
    Task SendEmailAsync(string toEmail, string subject, string body, bool isHtml = false);
    Task SendOtpEmailAsync(string toEmail, string fullName, string otpCode, string purpose);
    Task SendSecurityAlertAsync(string toEmail, string adminName, string targetUserEmail, string alertReason, int threatScore);
}
