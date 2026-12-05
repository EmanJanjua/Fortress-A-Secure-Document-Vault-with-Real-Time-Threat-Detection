using Fortress.Modules.Module06_VaultManagement;
using Fortress.Shared.Contracts;
using Fortress.Shared.Database;
using Fortress.Shared.Models;
using Fortress.Modules.Module01_UserRoleManagement;
using Fortress.Shared.Enums;
using Fortress.Shared.Exceptions;
using Fortress.Shared.Utilities;
using Fortress.Core.Interfaces;
using Fortress.Core.Models.Domain;
using Fortress.Modules.Module05_AccessControl;
using Fortress.Services.Audit;
using Fortress.Services.Authentication;
using Fortress.Services.Threat;
using Xunit;

namespace Fortress.Tests;

public class Slice1SecurityTests
{
    [Fact]
    public void UserSession_TopSecretStepUp_IsSessionAndVaultScopedWith10MinuteTtl()
    {
        var session = new UserSession
        {
            UserId = 4,
            ExpiresAt = DateTime.UtcNow.AddHours(4),
            TopSecretVaultId = 3,
            TopSecretTokenExpiresAt = DateTime.UtcNow.AddMinutes(10),
            IsRevoked = false
        };

        Assert.True(session.HasValidTopSecretStepUp(3));
        Assert.False(session.HasValidTopSecretStepUp(99));

        session.IsRevoked = true;
        Assert.False(session.HasValidTopSecretStepUp(3));

        session.IsRevoked = false;
        session.TopSecretTokenExpiresAt = DateTime.UtcNow.AddSeconds(-1);
        Assert.False(session.HasValidTopSecretStepUp(3));
    }

    [Fact]
    public void ThreatScore_And_FailedLoginCooldown_AreSeparate()
    {
        var member = new Member { UserId = 10, Status = AccountStatus.Active, ThreatScore = 0 };
        member.FailedLoginAttempts = 5;
        member.LockoutExpiresAt = DateTime.UtcNow.AddMinutes(15);

        Assert.True(member.IsInCooldown());
        Assert.False(member.IsLocked()); // Cooldown is not permanent critical lock

        member.IncreaseThreatScore(40);
        Assert.Equal(ThreatLevel.Suspicious, member.GetThreatLevel());
        Assert.False(member.IsLocked());

        member.IncreaseThreatScore(30); // Reaches 70 critical threshold
        Assert.Equal(ThreatLevel.Critical, member.GetThreatLevel());
        Assert.True(member.IsLocked());
    }

    [Fact]
    public void CryptoHelper_Pbkdf2_And_OtpHashing_VerifyCorrectly()
    {
        byte[] salt = CryptoHelper.GenerateSalt(32);
        byte[] hash = CryptoHelper.HashPassword("Fortress@2026!", salt);

        Assert.True(CryptoHelper.VerifyPassword("Fortress@2026!", hash, salt));
        Assert.False(CryptoHelper.VerifyPassword("WrongPass!", hash, salt));

        byte[] otpSalt = CryptoHelper.GenerateSalt(32);
        byte[] otpHash = CryptoHelper.HashOtp("654321", otpSalt);
        Assert.True(CryptoHelper.ConstantTimeEquals(otpHash, CryptoHelper.HashOtp("654321", otpSalt)));
        Assert.False(CryptoHelper.ConstantTimeEquals(otpHash, CryptoHelper.HashOtp("111111", otpSalt)));
    }

    [Fact]
    public void VaultClassification_UsesCanonicalTopSecret()
    {
        Assert.Equal("TopSecret", VaultClassification.TopSecret.ToString());
    }

    [Fact]
    public void AuditLogger_VerifyChain_DetectsTampering()
    {
        var repo = new InMemoryAuditRepo();
        var logger = new AuditLogger(repo);

        logger.Log(1, "LOGIN_SUCCESS", "admin@fortress.local", AuditResult.Allowed, "TestHost");
        logger.Log(4, "FILE_VIEW", "VaultId:1", AuditResult.Allowed, "TestHost");

        var validResult = logger.VerifyChain();
        Assert.True(validResult.IsValid);
        Assert.Null(validResult.TamperedLogId);

        // Simulate row tamper
        repo.Entries[1].Action = "TAMPERED_ACTION";
        var tampered = logger.VerifyChain();
        Assert.False(tampered.IsValid);
        Assert.Equal(2, tampered.TamperedLogId);
    }

    [Fact]
    public void AccessGuard_DeniesTopSecretVault_WithoutVerifiedStepUp()
    {
        var userRepo = new StubUserRepo();
        var vaultRepo = new StubVaultRepo(VaultClassification.TopSecret);
        var auditLogger = new AuditLogger(new InMemoryAuditRepo());
        var threatRepo = new StubThreatRepo();
        var threatEngine = new ThreatEngine(threatRepo, userRepo, new NoOpEmail(), auditLogger);
        var guard = new AccessGuard(userRepo, vaultRepo, auditLogger, threatEngine);

        var member = userRepo.GetById(4)!;
        var ctx = new VaultAccessContext { VaultId = 3, RequestedAction = "VIEW", IsOtpVerifiedForTopSecret = false };

        Assert.Throws<AccessDeniedException>(() => guard.Check(member, "FILE_VIEW", "VaultId:3", ctx));

        ctx.IsOtpVerifiedForTopSecret = true;
        Assert.True(guard.Check(member, "FILE_VIEW", "VaultId:3", ctx));
    }

    // ---- Test Fakes ----
    private sealed class InMemoryAuditRepo : IAuditRepository
    {
        public readonly List<AuditEntry> Entries = new();
        public long InsertAuditLog(AuditEntry entry) { entry.LogId = Entries.Count + 1; Entries.Add(entry); return entry.LogId; }
        public AuditEntry? GetLatestEntry() => Entries.LastOrDefault();
        public IReadOnlyList<AuditEntry> GetAllChronological() => Entries;
        public IReadOnlyList<AuditEntry> GetRecent(int count) => Entries.TakeLast(count).Reverse().ToList();
    }

    private sealed class StubUserRepo : IUserRepository
    {
        private readonly Member _member = new()
        {
            UserId = 4, FullName = "Test Member", Email = "m@fortress.local", EmailNormalized = "M@FORTRESS.LOCAL",
            RoleId = (int)UserRole.Member, Status = AccountStatus.Active, IsSystemAccount = false
        };
        public User? GetById(int userId) => userId == 4 ? _member : null;
        public User? GetByEmail(string email) => _member;
        public int Insert(User user) => 4;
        public void Update(User user) { }
        public void UpdatePassword(int userId, byte[] passwordHash, byte[] salt) { }
        public void UpdateStatus(int userId, string status) { }
        public void LockUser(int userId, string? reason) { _member.Status = AccountStatus.Locked; }
        public void UpdateFailedLoginState(int userId, byte failedAttempts, DateTime? lockoutExpiresAt) { }
        public void UpdateLastLogin(int userId) { }
        public void UpdateThreatScore(int userId, int threatScore) => _member.ThreatScore = threatScore;
        public void RecordLoginAttempt(int? userId, string email, bool success, string? deviceName, string? ipAddress) { }
        public IReadOnlyList<User> GetAll() => new[] { _member };
        public IReadOnlyList<string> GetUserPermissions(int userId) => new[] { "FILE_VIEW", "FILE_DOWNLOAD" };
    }

    private sealed class StubVaultRepo : IVaultRepository
    {
        private readonly Vault _vault;
        public StubVaultRepo(VaultClassification c) => _vault = new Vault { VaultId = 3, Name = "Exec", Classification = c, OwnerId = 1, IsActive = true };
        public Vault? GetById(int vaultId) => vaultId == 3 ? _vault : null;
        public IReadOnlyList<Vault> GetAllVaults() => new[] { _vault };
        public IReadOnlyList<Vault> GetVaultsByOwner(int ownerId) => Array.Empty<Vault>();
        public IReadOnlyList<Vault> GetAccessibleVaults(int userId) => new[] { _vault };
        public int CreateVault(Vault vault) => 3;
        public void UpdateVault(Vault vault) { }
        public VaultAccess? GetAccess(int vaultId, int userId) => new() { VaultId = 3, UserId = userId, CanView = true };
        public IReadOnlyList<VaultAccess> GetAccessList(int vaultId) => Array.Empty<VaultAccess>();
        public void SetAccess(VaultAccess access) { }
        public void RemoveAccess(int vaultId, int userId) { }
    }

    private sealed class StubThreatRepo : IThreatRepository
    {
        public void InsertEvent(ThreatEvent threatEvent) { }
        public ThreatRule? GetRule(string eventType) => new() { EventType = eventType, Points = 5, IsEnabled = true };
        public IReadOnlyList<ThreatRule> GetAllRules() => Array.Empty<ThreatRule>();
        public IReadOnlyList<ThreatEvent> GetRecentAllEvents(int count = 100) => Array.Empty<ThreatEvent>();
        public IReadOnlyList<ThreatEvent> GetRecentEvents(int userId, TimeSpan window) => Array.Empty<ThreatEvent>();
        public int GetUserRecentEventCount(int userId, string eventType, TimeSpan window) => 0;
        public void UpdateRule(string eventType, int points, bool isEnabled) { }
    }

    private sealed class NoOpEmail : IEmailSender
    {
        public Task SendEmailAsync(string toEmail, string subject, string body, bool isHtml = false) => Task.CompletedTask;
        public Task SendOtpEmailAsync(string toEmail, string fullName, string otpCode, string purpose) => Task.CompletedTask;
        public Task SendSecurityAlertAsync(string toEmail, string adminName, string targetUserEmail, string alertReason, int threatScore) => Task.CompletedTask;
    }
}
