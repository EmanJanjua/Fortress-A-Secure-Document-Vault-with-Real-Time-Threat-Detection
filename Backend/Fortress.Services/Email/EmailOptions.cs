using System.Net;
using System.Net.Mail;
using Microsoft.Extensions.Configuration;

namespace Fortress.Services.Email;

public sealed class EmailOptions
{
    public string Provider { get; set; } = "Smtp";
    public bool EnableConsoleFallback { get; set; } = true;
    public SmtpOptions Smtp { get; set; } = new();

    public static EmailOptions FromConfiguration(IConfiguration configuration)
    {
        var opts = new EmailOptions();
        configuration.GetSection("Email").Bind(opts);

        // Support legacy top-level Smtp section in appsettings.json or user-secrets
        if (string.IsNullOrWhiteSpace(opts.Smtp.FromEmail))
            configuration.GetSection("Smtp").Bind(opts.Smtp);

        return opts;
    }
}

public sealed class SmtpOptions
{
    public string Host { get; set; } = "smtp.gmail.com";
    public int Port { get; set; } = 587;
    public bool EnableSsl { get; set; } = true;
    public string FromEmail { get; set; } = string.Empty;
    public string Password { get; set; } = string.Empty;
}

public static class EmailSecurityHelper
{
    public static string SanitizeHeaderValue(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return string.Empty;
        return value.Replace("\r", string.Empty).Replace("\n", string.Empty).Trim();
    }

    public static string ValidateAndNormalizeEmail(string? email, string paramName = "toEmail")
    {
        if (string.IsNullOrWhiteSpace(email))
            throw new ArgumentException("Recipient email cannot be empty.", paramName);

        if (email.Contains('\r') || email.Contains('\n'))
            throw new ArgumentException("Email address contains invalid newline characters.", paramName);

        string trimmed = email.Trim();
        if (trimmed.Length > 254 || !MailAddress.TryCreate(trimmed, out var parsed) || !string.Equals(parsed.Address, trimmed, StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("Invalid email address format.", paramName);

        return parsed.Address;
    }

    public static string FormatPurposeLabel(string? purpose) => (purpose ?? string.Empty).Trim().ToUpperInvariant() switch
    {
        "REGISTER" => "Account Registration",
        "LOGIN" => "Sign-In Verification",
        "PASSWORD_RESET" => "Password Reset",
        "SENSITIVE_ACTION" => "Top-Secret Vault Access",
        var other when !string.IsNullOrWhiteSpace(other) => other,
        _ => "Account Verification"
    };

    public static string BuildOtpHtml(string fullName, string otpCode, string purpose)
    {
        string safeName = WebUtility.HtmlEncode(string.IsNullOrWhiteSpace(fullName) ? "there" : fullName.Trim());
        string safeCode = WebUtility.HtmlEncode(otpCode);
        string safePurpose = WebUtility.HtmlEncode(FormatPurposeLabel(purpose));
        return $@"<!DOCTYPE html>
<html lang=""en"">
<head>
  <meta charset=""utf-8"">
  <meta name=""viewport"" content=""width=device-width,initial-scale=1"">
  <title>Fortress Verification Code</title>
</head>
<body style=""margin:0;padding:0;background-color:#F4F6F9;font-family:Segoe UI,Arial,Helvetica,sans-serif;color:#1F2937;"">
  <div style=""display:none;max-height:0;overflow:hidden;opacity:0;"">Use your one-time Fortress verification code within 5 minutes.</div>
  <table role=""presentation"" width=""100%"" cellpadding=""0"" cellspacing=""0"" style=""background-color:#F4F6F9;padding:32px 16px;"">
    <tr>
      <td align=""center"">
        <table role=""presentation"" width=""540"" cellpadding=""0"" cellspacing=""0"" style=""max-width:540px;width:100%;background-color:#FFFFFF;border:1px solid #D9E2EC;border-radius:10px;overflow:hidden;"">
          <tr>
            <td style=""background-color:#1E5F8A;padding:20px 28px;color:#FFFFFF;"">
              <div style=""font-size:18px;font-weight:700;letter-spacing:0.3px;"">Fortress Security Vault</div>
              <div style=""font-size:13px;color:#DCEEFB;margin-top:4px;"">{safePurpose}</div>
            </td>
          </tr>
          <tr>
            <td style=""padding:28px;"">
              <p style=""margin:0 0 14px;font-size:15px;line-height:1.5;"">Hello {safeName},</p>
              <p style=""margin:0 0 20px;font-size:15px;line-height:1.5;color:#374151;"">Enter the verification code below to complete your <strong>{safePurpose}</strong> request:</p>
              <div style=""margin:20px 0;padding:16px 20px;text-align:center;font-size:30px;font-weight:700;letter-spacing:8px;background-color:#F0F7FC;border:1px solid #B8D9F0;border-radius:8px;color:#1E5F8A;"">{safeCode}</div>
              <p style=""margin:0 0 10px;font-size:13px;line-height:1.5;color:#4B5563;"">This code will expire in <strong>5 minutes</strong> and can only be used once.</p>
              <p style=""margin:0;font-size:13px;line-height:1.5;color:#6B7280;"">For your security, do not share this code with anyone. If you did not request this verification, you can safely ignore this message.</p>
            </td>
          </tr>
          <tr>
            <td style=""padding:14px 28px;background-color:#F9FAFB;border-top:1px solid #E5E7EB;font-size:12px;color:#6B7280;"">
              Automated transactional security notification from Fortress Security Vault.
            </td>
          </tr>
        </table>
      </td>
    </tr>
  </table>
</body>
</html>";
    }

    public static string BuildOtpText(string fullName, string otpCode, string purpose)
    {
        string safeName = string.IsNullOrWhiteSpace(fullName) ? "there" : fullName.Trim();
        string purposeLabel = FormatPurposeLabel(purpose);
        return $"Hello {safeName},\n\n"
             + $"Your Fortress Security Vault verification code for {purposeLabel} is:\n\n"
             + $"{otpCode}\n\n"
             + "This code expires in 5 minutes and can only be used once.\n"
             + "Do not share this code with anyone. If you did not request this, you can safely ignore this email.\n\n"
             + "Fortress Security Vault";
    }

    public static string BuildSecurityAlertHtml(string adminName, string targetUserEmail, string alertReason, int threatScore)
    {
        string safeAdmin = WebUtility.HtmlEncode(string.IsNullOrWhiteSpace(adminName) ? "Administrator" : adminName.Trim());
        string safeTarget = WebUtility.HtmlEncode(targetUserEmail);
        string safeReason = WebUtility.HtmlEncode(alertReason);
        string timestamp = $"{DateTime.UtcNow:yyyy-MM-dd HH:mm:ss} UTC";
        return $@"<!DOCTYPE html>
<html lang=""en"">
<head>
  <meta charset=""utf-8"">
  <meta name=""viewport"" content=""width=device-width,initial-scale=1"">
  <title>Fortress Security Alert</title>
</head>
<body style=""margin:0;padding:0;background-color:#F4F6F9;font-family:Segoe UI,Arial,Helvetica,sans-serif;color:#1F2937;"">
  <table role=""presentation"" width=""100%"" cellpadding=""0"" cellspacing=""0"" style=""background-color:#F4F6F9;padding:32px 16px;"">
    <tr>
      <td align=""center"">
        <table role=""presentation"" width=""560"" cellpadding=""0"" cellspacing=""0"" style=""max-width:560px;width:100%;background-color:#FFFFFF;border:1px solid #FECACA;border-radius:10px;overflow:hidden;"">
          <tr>
            <td style=""background-color:#991B1B;padding:18px 28px;color:#FFFFFF;"">
              <div style=""font-size:17px;font-weight:700;"">Fortress Security Alert: Account Protection Triggered</div>
            </td>
          </tr>
          <tr>
            <td style=""padding:24px 28px;font-size:14px;line-height:1.6;"">
              <p style=""margin:0 0 14px;"">Hello {safeAdmin},</p>
              <p style=""margin:0 0 16px;"">An account has been automatically locked due to elevated threat activity:</p>
              <table role=""presentation"" width=""100%"" cellpadding=""6"" cellspacing=""0"" style=""background:#FEF2F2;border:1px solid #FECACA;border-radius:6px;"">
                <tr><td><strong>Target User:</strong></td><td>{safeTarget}</td></tr>
                <tr><td><strong>Threat Score:</strong></td><td>{threatScore} / 100</td></tr>
                <tr><td><strong>Reason:</strong></td><td>{safeReason}</td></tr>
                <tr><td><strong>Timestamp:</strong></td><td>{timestamp}</td></tr>
              </table>
              <p style=""margin:16px 0 0;font-size:13px;color:#6B7280;"">All active sessions for this user have been revoked. Please review the Fortress audit log.</p>
            </td>
          </tr>
        </table>
      </td>
    </tr>
  </table>
</body>
</html>";
    }

    public static string BuildSecurityAlertText(string adminName, string targetUserEmail, string alertReason, int threatScore) =>
        $"Fortress Security Notice: Account Auto-Locked\n\nAdmin: {adminName}\nTarget User: {targetUserEmail}\nThreat Score: {threatScore} / 100\nReason: {alertReason}\nTimestamp: {DateTime.UtcNow:yyyy-MM-dd HH:mm:ss} UTC\n\nAll active user sessions have been revoked. Review the audit log in Fortress Security Vault.";

    public static string TruncateError(string? message, int maxLength = 500)
    {
        if (string.IsNullOrWhiteSpace(message)) return "Email delivery failed.";
        string cleaned = SanitizeHeaderValue(message);
        return cleaned.Length <= maxLength ? cleaned : cleaned[..maxLength];
    }
}
