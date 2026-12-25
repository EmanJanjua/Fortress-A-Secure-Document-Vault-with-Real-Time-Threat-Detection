using System.Net;
using System.Net.Mail;
using System.Net.Mime;
using System.Text;
using System.Text.RegularExpressions;
using Fortress.Shared.Contracts;
using Microsoft.Extensions.Configuration;

namespace Fortress.Services.Email;

/// <summary>
/// Legacy SMTP Email Sender supporting Gmail SMTP (smtp.gmail.com:587) with App Passwords.
/// Hardened with CR/LF sanitization, multipart plain-text + HTML support, strict Dev-only fallback, and IRichEmailSender delivery results.
/// </summary>
public class SmtpEmailSender : IRichEmailSender
{
    private readonly string _host;
    private readonly int _port;
    private readonly bool _enableSsl;
    private readonly string _fromEmail;
    private readonly string _password;
    private readonly bool _isConfigured;
    private readonly bool _allowDevFallback;

    public SmtpEmailSender(IConfiguration configuration, bool isDevelopment = false)
    {
        var emailOpts = EmailOptions.FromConfiguration(configuration);
        _host = (emailOpts.Smtp.Host ?? "smtp.gmail.com").Trim();
        _port = emailOpts.Smtp.Port > 0 ? emailOpts.Smtp.Port : 587;
        _enableSsl = emailOpts.Smtp.EnableSsl;
        _fromEmail = (emailOpts.Smtp.FromEmail ?? string.Empty).Trim();
        _password = (emailOpts.Smtp.Password ?? string.Empty).Replace(" ", string.Empty).Trim();
        _allowDevFallback = isDevelopment && emailOpts.EnableConsoleFallback;
        _isConfigured = !string.IsNullOrWhiteSpace(_fromEmail) && !string.IsNullOrWhiteSpace(_password);
    }

    public SmtpEmailSender(string host, int port, bool enableSsl, string fromEmail, string password, bool allowDevFallback = false)
    {
        _host = (host ?? "smtp.gmail.com").Trim();
        _port = port > 0 ? port : 587;
        _enableSsl = enableSsl;
        _fromEmail = (fromEmail ?? string.Empty).Trim();
        _password = (password ?? string.Empty).Replace(" ", string.Empty).Trim();
        _allowDevFallback = allowDevFallback;
        _isConfigured = !string.IsNullOrWhiteSpace(_fromEmail) && !string.IsNullOrWhiteSpace(_password);
    }

    public Task SendEmailAsync(string toEmail, string subject, string body, bool isHtml = false) =>
        SendEmailWithResultAsync(toEmail, subject, body, isHtml);

    public Task SendOtpEmailAsync(string toEmail, string fullName, string otpCode, string purpose) =>
        SendOtpEmailWithResultAsync(toEmail, fullName, otpCode, purpose);

    public Task SendSecurityAlertAsync(string toEmail, string adminName, string targetUserEmail, string alertReason, int threatScore) =>
        SendSecurityAlertWithResultAsync(toEmail, adminName, targetUserEmail, alertReason, threatScore);

    public Task<EmailSendResult> SendEmailWithResultAsync(
        string toEmail,
        string subject,
        string body,
        bool isHtml = false,
        string? idempotencyKey = null,
        CancellationToken cancellationToken = default)
    {
        string? plainText = isHtml ? StripHtmlFallback(body) : body;
        string? htmlBody = isHtml ? body : null;
        return SendCoreAsync(toEmail, subject, plainText, htmlBody, idempotencyKey, cancellationToken);
    }

    public Task<EmailSendResult> SendOtpEmailWithResultAsync(
        string toEmail,
        string fullName,
        string otpCode,
        string purpose,
        string? idempotencyKey = null,
        CancellationToken cancellationToken = default)
    {
        string safeSubject = EmailSecurityHelper.SanitizeHeaderValue($"Fortress Vault - {EmailSecurityHelper.FormatPurposeLabel(purpose)}");
        string html = EmailSecurityHelper.BuildOtpHtml(fullName, otpCode, purpose);
        string text = EmailSecurityHelper.BuildOtpText(fullName, otpCode, purpose);
        return SendCoreAsync(toEmail, safeSubject, text, html, idempotencyKey, cancellationToken);
    }

    public Task<EmailSendResult> SendSecurityAlertWithResultAsync(
        string toEmail,
        string adminName,
        string targetUserEmail,
        string alertReason,
        int threatScore,
        string? idempotencyKey = null,
        CancellationToken cancellationToken = default)
    {
        string safeSubject = EmailSecurityHelper.SanitizeHeaderValue($"Fortress Security Notice: Account Locked ({targetUserEmail})");
        string html = EmailSecurityHelper.BuildSecurityAlertHtml(adminName, targetUserEmail, alertReason, threatScore);
        string text = EmailSecurityHelper.BuildSecurityAlertText(adminName, targetUserEmail, alertReason, threatScore);
        return SendCoreAsync(toEmail, safeSubject, text, html, idempotencyKey, cancellationToken);
    }

    private async Task<EmailSendResult> SendCoreAsync(
        string toEmail,
        string subject,
        string? plainText,
        string? htmlBody,
        string? idempotencyKey,
        CancellationToken cancellationToken)
    {
        string safeTo = EmailSecurityHelper.ValidateAndNormalizeEmail(toEmail);
        string safeSubject = EmailSecurityHelper.SanitizeHeaderValue(subject);

        if (!_isConfigured)
        {
            if (_allowDevFallback)
            {
                Console.WriteLine($"[DEV SMTP FALLBACK] To: {safeTo} | Subject: {safeSubject}");
                if (!string.IsNullOrWhiteSpace(plainText))
                {
                    Console.WriteLine($"[DEV SMTP FALLBACK BODY] {plainText.Replace("\r", " ").Replace("\n", " | ")}");
                }
                return new EmailSendResult(true, "dev-smtp-fallback", null);
            }

            return new EmailSendResult(false, null, "SMTP email provider is not configured (missing FromEmail or Password).");
        }

        try
        {
            using var client = new SmtpClient(_host, _port)
            {
                DeliveryMethod = SmtpDeliveryMethod.Network,
                UseDefaultCredentials = false,
                EnableSsl = _enableSsl,
                Credentials = new NetworkCredential(_fromEmail, _password),
                Timeout = 20000
            };

            using var message = new MailMessage
            {
                From = new MailAddress(_fromEmail, "Fortress Vault", Encoding.UTF8),
                Subject = safeSubject,
                SubjectEncoding = Encoding.UTF8,
                BodyEncoding = Encoding.UTF8
            };
            message.To.Add(new MailAddress(safeTo));
            message.ReplyToList.Add(new MailAddress(_fromEmail, "Fortress Vault", Encoding.UTF8));
            message.Headers.Add("X-Entity-Ref-ID", string.IsNullOrWhiteSpace(idempotencyKey) ? Guid.NewGuid().ToString("N") : EmailSecurityHelper.SanitizeHeaderValue(idempotencyKey));

            if (!string.IsNullOrWhiteSpace(htmlBody))
            {
                string safeText = string.IsNullOrWhiteSpace(plainText) ? StripHtmlFallback(htmlBody) : plainText;
                var plainView = AlternateView.CreateAlternateViewFromString(safeText, Encoding.UTF8, MediaTypeNames.Text.Plain);
                plainView.TransferEncoding = TransferEncoding.QuotedPrintable;
                var htmlView = AlternateView.CreateAlternateViewFromString(htmlBody, Encoding.UTF8, MediaTypeNames.Text.Html);
                htmlView.TransferEncoding = TransferEncoding.QuotedPrintable;
                message.AlternateViews.Add(plainView);
                message.AlternateViews.Add(htmlView);
            }
            else
            {
                message.Body = plainText ?? string.Empty;
                message.IsBodyHtml = false;
            }

            await client.SendMailAsync(message, cancellationToken);
            return new EmailSendResult(true, null, null);
        }
        catch (Exception ex)
        {
            return new EmailSendResult(false, null, EmailSecurityHelper.TruncateError(ex.Message));
        }
    }

    private static string StripHtmlFallback(string html)
    {
        string stripped = Regex.Replace(html ?? string.Empty, "<[^>]+>", " ");
        stripped = WebUtility.HtmlDecode(stripped);
        stripped = Regex.Replace(stripped, @"\s+", " ").Trim();
        return string.IsNullOrWhiteSpace(stripped) ? "Fortress Security Vault Notification" : stripped;
    }
}
