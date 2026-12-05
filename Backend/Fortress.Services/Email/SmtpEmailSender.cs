using Fortress.Modules.Module06_VaultManagement;
using Fortress.Shared.Contracts;
using Fortress.Shared.Database;
using Fortress.Shared.Models;
using Fortress.Modules.Module01_UserRoleManagement;
using Fortress.Core.Interfaces;
using Microsoft.Extensions.Configuration;
using System.Net;
using System.Net.Mail;

namespace Fortress.Services.Email;

/// <summary>
/// SMTP Email Sender supporting Gmail SMTP (smtp.gmail.com:587) with App Passwords.
/// Fallback: If offline or SMTP is unconfigured, logs cleanly without crashing application flow.
/// </summary>
public class SmtpEmailSender : IEmailSender
{
    private readonly string _host;
    private readonly int _port;
    private readonly bool _enableSsl;
    private readonly string _fromEmail;
    private readonly string _password;
    private readonly bool _isConfigured;

    public SmtpEmailSender(IConfiguration configuration)
    {
        _host = configuration["Smtp:Host"] ?? "smtp.gmail.com";
        _port = int.TryParse(configuration["Smtp:Port"], out int p) ? p : 587;
        _enableSsl = bool.TryParse(configuration["Smtp:EnableSsl"], out bool ssl) ? ssl : true;
        _fromEmail = configuration["Smtp:FromEmail"] ?? "";
        _password = configuration["Smtp:Password"] ?? "";

        _isConfigured = !string.IsNullOrWhiteSpace(_fromEmail) && !string.IsNullOrWhiteSpace(_password);
    }

    public SmtpEmailSender(string host, int port, bool enableSsl, string fromEmail, string password)
    {
        _host = host;
        _port = port;
        _enableSsl = enableSsl;
        _fromEmail = fromEmail;
        _password = password;
        _isConfigured = !string.IsNullOrWhiteSpace(_fromEmail) && !string.IsNullOrWhiteSpace(_password);
    }

    public async Task SendEmailAsync(string toEmail, string subject, string body, bool isHtml = false)
    {
        if (string.IsNullOrWhiteSpace(toEmail))
            throw new ArgumentException("Recipient email cannot be empty.", nameof(toEmail));

        if (!_isConfigured)
        {
            Console.ForegroundColor = ConsoleColor.Yellow;
            Console.WriteLine($"[EMAIL MOCK/OFFLINE] To: {toEmail} | Subject: {subject}\n{body}");
            Console.ResetColor();
            return;
        }

        try
        {
            using var client = new SmtpClient(_host, _port)
            {
                EnableSsl = _enableSsl,
                Credentials = new NetworkCredential(_fromEmail, _password),
                Timeout = 10000 // 10 seconds timeout
            };

            using var message = new MailMessage(_fromEmail, toEmail, subject, body)
            {
                IsBodyHtml = isHtml
            };

            await client.SendMailAsync(message);
        }
        catch (Exception ex)
        {
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine($"[EMAIL ERROR] Failed to send email to {toEmail}: {ex.Message}");
            Console.ResetColor();
            // In accordance with specification: email failures must be handled gracefully after database commit.
        }
    }

    public async Task SendOtpEmailAsync(string toEmail, string fullName, string otpCode, string purpose)
    {
        string subject = $"Fortress Security Verification Code: {otpCode}";
        string body = $@"Hello {fullName},

Your one-time security verification code (OTP) for {purpose} is:

    ======================
            {otpCode}
    ======================

This code will expire in 5 minutes.
For your security, never share this code with anyone.

If you did not request this verification, please contact your Fortress Administrator immediately.

--
Fortress - Secure Document Vault Security System";

        await SendEmailAsync(toEmail, subject, body, isHtml: false);
    }

    public async Task SendSecurityAlertAsync(string toEmail, string adminName, string targetUserEmail, string alertReason, int threatScore)
    {
        string subject = $"[CRITICAL SECURITY ALERT] Account Locked: {targetUserEmail}";
        string body = $@"URGENT SECURITY ALERT FOR SUPER USER:

Admin: {adminName}
Target User: {targetUserEmail}
Threat Score: {threatScore} / 100
Status: ACCOUNT AUTOMATICALLY LOCKED
Reason: {alertReason}
Timestamp: {DateTime.UtcNow:yyyy-MM-dd HH:mm:ss} UTC

The Fortress Threat Detection Engine has automatically quarantined this account.
Please log in to the Fortress Super User Control Center to review the audit trail and take necessary administrative action.

--
Fortress Threat Engine Real-time Surveillance";

        await SendEmailAsync(toEmail, subject, body, isHtml: false);
    }
}
