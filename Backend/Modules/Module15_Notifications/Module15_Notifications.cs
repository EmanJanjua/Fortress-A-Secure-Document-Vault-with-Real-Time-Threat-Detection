using System.Net;

namespace Fortress.Modules.Module15_Notifications;

/// <summary>
/// Basic OOP model describing a formatted outbound security or OTP notification message.
/// </summary>
public class NotificationMessage
{
    public string RecipientEmail { get; set; } = string.Empty;
    public string NotificationType { get; set; } = string.Empty;
    public string Subject { get; set; } = string.Empty;
    public string BodyText { get; set; } = string.Empty;
}

/// <summary>
/// Module 15: Basic OOP notification builder and helper for Gmail SMTP alerts
/// (PDF Pages 10–11: Registration OTP, Login OTP, Reset OTP, Top Secret OTP, External Share OTP, Role Change OTP, Super User Lock Alert).
/// </summary>
public static class NotificationMessageHelper
{
    public static NotificationMessage BuildOtpNotification(string email, string fullName, string otpCode, string purpose)
    {
        string safeName = string.IsNullOrWhiteSpace(fullName) ? "User" : fullName.Trim();
        return new NotificationMessage
        {
            RecipientEmail = email.Trim(),
            NotificationType = $"OTP_{purpose}",
            Subject = $"Fortress Security - {purpose} Verification Code",
            BodyText = $"Hello {safeName},\n\nYour 6-digit verification code for {purpose} is: {otpCode}\nThis code expires in 5 minutes.\n\nFortress Security Vault"
        };
    }

    public static NotificationMessage BuildLockoutAlert(string superUserEmail, string targetEmail, string reason, int threatScore)
    {
        return new NotificationMessage
        {
            RecipientEmail = superUserEmail.Trim(),
            NotificationType = "SECURITY_ALERT",
            Subject = $"Fortress Security Alert: Account Locked ({WebUtility.HtmlEncode(targetEmail)})",
            BodyText = $"Security Alert: Account {targetEmail} reached ThreatScore {threatScore}/100 and was automatically locked.\nReason: {reason}"
        };
    }

    public static bool IsValidDeliveryStatus(string status)
    {
        return status == "Pending" || status == "Sent" || status == "Failed";
    }
}
