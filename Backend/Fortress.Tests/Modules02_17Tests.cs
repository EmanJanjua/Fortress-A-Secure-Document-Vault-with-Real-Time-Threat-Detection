using System.Text;
using Fortress.Modules.Module01_UserRoleManagement;
using Fortress.Modules.Module02_Authentication;
using Fortress.Modules.Module03_OTPVerification;
using Fortress.Modules.Module04_PasswordReset;
using Fortress.Modules.Module08_FileVersioning;
using Fortress.Modules.Module09_SecureFileSharing;
using Fortress.Modules.Module10_GuestManagement;
using Fortress.Modules.Module11_ThreatDetection;
using Fortress.Modules.Module12_ThreatScoring;
using Fortress.Modules.Module13_AuditLogging;
using Fortress.Modules.Module14_AuditHashChain;
using Fortress.Modules.Module15_Notifications;
using Fortress.Modules.Module16_DashboardAnalytics;
using Fortress.Modules.Module17_SystemConfiguration;
using Fortress.Shared.Enums;
using Fortress.Shared.Exceptions;
using Fortress.Shared.Models;
using Fortress.Shared.Utilities;
using Xunit;

namespace Fortress.Tests;

public class Modules02_17Tests
{
    [Fact]
    public void Module02_AuthenticationWorkflow_ValidatesAndRoutesAllSixRoles()
    {
        AuthenticationWorkflow.ValidateRegistrationInputs("Amna Janjua", "amna@fortress.local", "StrongPass123!");
        Assert.Throws<ArgumentException>(() => AuthenticationWorkflow.ValidateRegistrationInputs("", "amna@fortress.local", "StrongPass123!"));

        var creds = PasswordResetHelper.CreateSaltedCredentials("StrongPass123!");
        Assert.True(AuthenticationWorkflow.VerifyPassword("StrongPass123!", creds.PasswordHash, creds.Salt));
        Assert.False(AuthenticationWorkflow.VerifyPassword("WrongPass!", creds.PasswordHash, creds.Salt));

        Assert.Equal("pages/dashboards/superuser-dashboard.html", AuthenticationWorkflow.GetDashboardRouteForRole((int)UserRole.SuperUser));
        Assert.Equal("pages/dashboards/security-admin-dashboard.html", AuthenticationWorkflow.GetDashboardRouteForRole((int)UserRole.SecurityAdmin));
        Assert.Equal("pages/dashboards/vault-manager-dashboard.html", AuthenticationWorkflow.GetDashboardRouteForRole((int)UserRole.VaultManager));
        Assert.Equal("pages/dashboards/member-dashboard.html", AuthenticationWorkflow.GetDashboardRouteForRole((int)UserRole.Member));
        Assert.Equal("pages/dashboards/guest-dashboard.html", AuthenticationWorkflow.GetDashboardRouteForRole((int)UserRole.Guest));
        Assert.Equal("pages/dashboards/auditor-dashboard.html", AuthenticationWorkflow.GetDashboardRouteForRole((int)UserRole.Auditor));

        var lockedUser = UserFactory.CreateUser(
            (int)UserRole.Member, 11, "Locked Member", "locked@fortress.local", "LOCKED@FORTRESS.LOCAL",
            creds.PasswordHash, creds.Salt, AccountStatus.Locked, 75, false, null, DateTime.UtcNow, null, null);
        Assert.Throws<AccountLockedException>(() => AuthenticationWorkflow.EnsureAccountCanSignIn(lockedUser));

        var activeUser = UserFactory.CreateUser(
            (int)UserRole.Auditor, 12, "Auditor User", "auditor@fortress.local", "AUDITOR@FORTRESS.LOCAL",
            creds.PasswordHash, creds.Salt, AccountStatus.Active, 0, false, null, DateTime.UtcNow, null, null);
        AuthenticationWorkflow.EnsureAccountCanSignIn(activeUser);
        var loginResult = AuthenticationWorkflow.BuildLoginResult(activeUser);
        Assert.True(loginResult.RequiresOtp);
        Assert.Equal("pages/dashboards/auditor-dashboard.html", loginResult.DashboardRoute);
    }

    [Fact]
    public void Module03_OtpVerificationRules_GeneratesVerifiesAndChecksCooldown()
    {
        var otp = OtpVerificationRules.CreateOtp(5);
        Assert.Equal(6, otp.RawCode.Length);
        Assert.True(OtpVerificationRules.VerifyCodeHash(otp.RawCode, otp.Salt, otp.CodeHash));
        Assert.False(OtpVerificationRules.VerifyCodeHash("000000", otp.Salt, otp.CodeHash));

        Assert.False(OtpVerificationRules.CanSendAgain(DateTime.UtcNow.AddSeconds(-10), 1, 60, 3));
        Assert.False(OtpVerificationRules.CanSendAgain(DateTime.UtcNow.AddMinutes(-5), 3, 60, 3));
        Assert.True(OtpVerificationRules.CanSendAgain(DateTime.UtcNow.AddMinutes(-2), 1, 60, 3));

        var pendingMember = new Member { UserId = 20, Status = AccountStatus.PendingVerification, RoleId = (int)UserRole.Member };
        OtpVerificationRules.EnsureUserEligibleForOtp(pendingMember, OtpPurpose.REGISTER);
        Assert.Throws<FortressException>(() => OtpVerificationRules.EnsureUserEligibleForOtp(pendingMember, OtpPurpose.LOGIN));
    }

    [Fact]
    public void Module04_PasswordResetHelper_EnforcesLengthAndCreatesUniqueSalts()
    {
        Assert.Throws<ArgumentException>(() => PasswordResetHelper.ValidateNewPassword("short"));

        var first = PasswordResetHelper.CreateSaltedCredentials("NewPass#2026");
        var second = PasswordResetHelper.CreateSaltedCredentials("NewPass#2026");

        Assert.False(CryptoHelper.ConstantTimeEquals(first.Salt, second.Salt));
        Assert.True(CryptoHelper.VerifyPassword("NewPass#2026", first.PasswordHash, first.Salt));
        Assert.True(CryptoHelper.VerifyPassword("NewPass#2026", second.PasswordHash, second.Salt));
    }

    [Fact]
    public void Module08_FileVersioningHelper_ComputesSequenceAndVerifiesChecksum()
    {
        byte[] content = Encoding.UTF8.GetBytes("Fortress Confidential Contract v2");
        byte[] expectedHash = CryptoHelper.ComputeSha256(content);

        var versions = new List<FileVersion>
        {
            new FileVersion { VersionId = 1, FileId = 10, VersionNumber = 1, SizeBytes = 120, FileHash = expectedHash, UploadedBy = 1, UploadedAt = DateTime.UtcNow },
            new FileVersion { VersionId = 2, FileId = 10, VersionNumber = 2, SizeBytes = content.Length, FileHash = expectedHash, UploadedBy = 1, UploadedAt = DateTime.UtcNow }
        };

        Assert.Equal(3, FileVersioningHelper.GetNextVersionNumber(versions));
        Assert.Equal(1, FileVersioningHelper.GetNextVersionNumber(Array.Empty<FileVersion>()));
        Assert.Equal(2, FileVersioningHelper.FindVersionByNumber(versions, 2)?.VersionId);

        using var ms = new MemoryStream(content);
        Assert.True(FileVersioningHelper.VerifyChecksumMatches(ms, expectedHash));

        var summaries = FileVersioningHelper.ToSummaries(versions);
        Assert.Equal(2, summaries.Count);
        Assert.False(string.IsNullOrWhiteSpace(summaries[1].FileHashHex));
    }

    [Fact]
    public void Module09_ShareLinkRules_ValidatesBoundsGeneratesTokensAndLabelsStatus()
    {
        ShareLinkRules.ValidateCreateParameters(60, 3);
        Assert.Throws<ArgumentException>(() => ShareLinkRules.ValidateCreateParameters(0, 1));
        Assert.Throws<ArgumentException>(() => ShareLinkRules.ValidateCreateParameters(60, 0));

        var tokenPair = ShareLinkRules.GenerateTokenPair();
        Assert.False(string.IsNullOrWhiteSpace(tokenPair.RawToken));
        Assert.Equal(32, tokenPair.TokenHash.Length);

        Assert.Equal("Revoked", ShareLinkRules.GetStatusLabel(true, DateTime.UtcNow.AddHours(1), 0, 5));
        Assert.Equal("Expired", ShareLinkRules.GetStatusLabel(false, DateTime.UtcNow.AddMinutes(-1), 0, 5));
        Assert.Equal("Exhausted", ShareLinkRules.GetStatusLabel(false, DateTime.UtcNow.AddHours(1), 5, 5));
        Assert.Equal("Active", ShareLinkRules.GetStatusLabel(false, DateTime.UtcNow.AddHours(1), 2, 5));
    }

    [Fact]
    public void Module10_GuestExpiryManager_CalculatesAndDetectsExpiredGuests()
    {
        DateTime now = new DateTime(2026, 12, 7, 12, 0, 0, DateTimeKind.Utc);
        Assert.Equal(now.AddMinutes(30), GuestExpiryManager.CalculateExpiryDate(now, 30));
        Assert.Equal(now.AddMinutes(60), GuestExpiryManager.CalculateExpiryDate(now, 0));

        Assert.True(GuestExpiryManager.IsGuestAccountExpired((int)UserRole.Guest, DateTime.UtcNow.AddMinutes(-5)));
        Assert.False(GuestExpiryManager.IsGuestAccountExpired((int)UserRole.Guest, DateTime.UtcNow.AddMinutes(30)));
        Assert.False(GuestExpiryManager.IsGuestAccountExpired((int)UserRole.Member, DateTime.UtcNow.AddMinutes(-5)));
        Assert.Equal(0, GuestExpiryManager.ExpireOverdueGuests(null));
    }

    [Fact]
    public void Module11_ThreatDetector_DetectsUnusualHoursAndHandlesNullDbSafely()
    {
        Assert.True(ThreatDetector.IsUnusualHour(new DateTime(2026, 12, 7, 3, 0, 0, DateTimeKind.Utc)));
        Assert.False(ThreatDetector.IsUnusualHour(new DateTime(2026, 12, 7, 14, 0, 0, DateTimeKind.Utc)));
        Assert.False(ThreatDetector.HasExcessDownloads(null, 4));
        Assert.False(ThreatDetector.IsUnrecognizedDevice(null, 4, "Workstation-01"));
    }

    [Fact]
    public void Module12_ThreatScorePolicy_CalculatesLevelsDecayAndAutoLock()
    {
        Assert.Equal(100, ThreatScorePolicy.AddPoints(90, 25));
        Assert.Equal(35, ThreatScorePolicy.ReducePoints(40, 5));
        Assert.Equal(0, ThreatScorePolicy.ReducePoints(3, 5));

        Assert.Equal(ThreatLevel.Normal, ThreatScorePolicy.GetThreatLevel(25));
        Assert.Equal(ThreatLevel.Suspicious, ThreatScorePolicy.GetThreatLevel(40));
        Assert.Equal(ThreatLevel.Critical, ThreatScorePolicy.GetThreatLevel(70));

        Assert.True(ThreatScorePolicy.ShouldAutoLock(70, isSystemAccount: false, alreadyLocked: false));
        Assert.False(ThreatScorePolicy.ShouldAutoLock(85, isSystemAccount: true, alreadyLocked: false));
        Assert.False(ThreatScorePolicy.ShouldAutoLock(85, isSystemAccount: false, alreadyLocked: true));
    }

    [Fact]
    public void Module13_And_Module14_AuditLoggingAndHashChainDetectTampering()
    {
        Assert.Equal("UNKNOWN_ACTION", AuditLogHelper.NormalizeAction(" "));
        Assert.True(AuditLogHelper.IsActionAllowed(AuditResult.Allowed));

        DateTime t1 = new DateTime(2026, 12, 7, 10, 0, 0, DateTimeKind.Utc);
        DateTime t2 = t1.AddMinutes(1);

        byte[] hash1 = AuditHashChainCalculator.ComputeEntryHash(t1, 4, "FILE_UPLOAD", "Contract.pdf", AuditResult.Allowed, "Desktop", false, AuditHashChainCalculator.GenesisPrevHash);
        byte[] hash2 = AuditHashChainCalculator.ComputeEntryHash(t2, 4, "FILE_DOWNLOAD", "Contract.pdf", AuditResult.Allowed, "Desktop", false, hash1);

        byte[] expectedHash2 = AuditHashChainCalculator.ComputeEntryHash(t2, 4, "FILE_DOWNLOAD", "Contract.pdf", AuditResult.Allowed, "Desktop", false, hash1);
        Assert.True(AuditHashChainCalculator.HashesMatch(hash2, expectedHash2));

        // Tampering with resource breaks hash chain
        byte[] tamperedHash2 = AuditHashChainCalculator.ComputeEntryHash(t2, 4, "FILE_DOWNLOAD", "Other.pdf", AuditResult.Allowed, "Desktop", false, hash1);
        Assert.False(AuditHashChainCalculator.HashesMatch(hash2, tamperedHash2));

        string csv = AuditLogHelper.BuildCsv(new[]
        {
            new AuditExportRow { LogId = 1, TimestampUtc = t1, PerformerEmail = "member@fortress.local", Action = "FILE_UPLOAD", Resource = "Contract.pdf", Result = "Allowed", IsOverride = false, EntryHashHex = CryptoHelper.ToHexString(hash1) }
        });
        Assert.Contains("LogId,TimestampUtc,PerformerEmail,Action,Resource,Result,IsOverride,EntryHash", csv);
        Assert.Contains("FILE_UPLOAD", csv);
    }

    [Fact]
    public void Module15_NotificationMessageHelper_FormatsOtpAndLockoutAlerts()
    {
        var otpMsg = NotificationMessageHelper.BuildOtpNotification("user@fortress.local", "Amna", "123456", "LOGIN");
        Assert.Equal("OTP_LOGIN", otpMsg.NotificationType);
        Assert.Contains("123456", otpMsg.BodyText);

        var lockMsg = NotificationMessageHelper.BuildLockoutAlert("admin@fortress.local", "member@fortress.local", "WRONG_PASSWORD", 75);
        Assert.Equal("SECURITY_ALERT", lockMsg.NotificationType);
        Assert.Contains("75/100", lockMsg.BodyText);

        Assert.True(NotificationMessageHelper.IsValidDeliveryStatus("Sent"));
        Assert.False(NotificationMessageHelper.IsValidDeliveryStatus("Cancelled"));
    }

    [Fact]
    public void Module16_And_Module17_AnalyticsExportAndConfigPolicyValidateInputs()
    {
        var summary = new SecurityAnalyticsSummary
        {
            FailedLoginsCount = 9,
            LockedAccountsCount = 1,
            HighestThreatUserEmail = "member@fortress.local",
            HighestThreatUserName = "Member User",
            HighestThreatScore = 75,
            HighestSuspiciousDay = "2026-12-07",
            HighestSuspiciousDayCount = 4
        };

        string csv = ThreatAnalyticsCalculator.BuildAnalyticsCsv(summary);
        Assert.Contains("Metric,Details,Value", csv);
        Assert.Contains("FailedLogins", csv);
        Assert.Contains("2026-12-07", csv);

        Assert.Equal(5, SystemConfigurationPolicy.ParsePositiveInt("invalid", 5));
        Assert.Equal(10, SystemConfigurationPolicy.ParsePositiveInt("10", 5));
        Assert.Equal(75, SystemConfigurationPolicy.ValidateSettingValue("THREAT_CRITICAL_LIMIT", "75"));
        Assert.Throws<ArgumentException>(() => SystemConfigurationPolicy.ValidateSettingValue("THREAT_CRITICAL_LIMIT", "150"));
    }
}
