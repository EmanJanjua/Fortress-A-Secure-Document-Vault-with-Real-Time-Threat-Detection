using Fortress.Shared.Contracts;
using Fortress.Shared.Database;
using Fortress.Shared.Models;
using Fortress.Modules.Module01_UserRoleManagement;
using Fortress.Shared.Enums;
using Fortress.Shared.Exceptions;
using Fortress.Core.Interfaces;
using Fortress.Core.Models.Domain;
using Fortress.Modules.Module05_AccessControl;
using Fortress.Services.Audit;
using Fortress.Modules.Module07_FileManagement;
using Fortress.Services.Threat;
using Fortress.Modules.Module06_VaultManagement;
using System.Text;
using Xunit;

namespace Fortress.Tests;

public class Slice2DomainTests
{
    [Fact]
    public void FileService_StreamUpload_Versioning_Rename_And_SoftDelete_PreserveImmutableHistory()
    {
        string tempStorage = Path.Combine(Path.GetTempPath(), $"fortress_test_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempStorage);
        try
        {
            var userRepo = new MemUserRepo();
            var vaultRepo = new MemVaultRepo();
            var fileRepo = new MemFileRepo();
            var audit = new AuditLogger(new MemAuditRepo());
            var threat = new ThreatEngine(new MemThreatRepo(), userRepo, new NoOpMail(), audit);
            var guard = new AccessGuard(userRepo, vaultRepo, audit, threat);
            var fileService = new FileService(fileRepo, guard, audit, threat, tempStorage);

            var manager = userRepo.GetById(3)!;
            byte[] pdfV1 = Encoding.ASCII.GetBytes("%PDF-1.4\nInitial document content");
            using var s1 = new MemoryStream(pdfV1);
            var uploaded = fileService.UploadFileStream(manager, 1, s1, "policy.pdf", "application/pdf");

            Assert.Equal("policy.pdf", uploaded.FileName);
            Assert.Single(fileRepo.GetVersions(uploaded.FileId));

            byte[] pdfV2 = Encoding.ASCII.GetBytes("%PDF-1.7\nUpdated v2 document content");
            using var s2 = new MemoryStream(pdfV2);
            var v2 = fileService.UploadNewVersionStream(manager, uploaded.FileId, s2, "policy_v2.pdf");

            Assert.Equal(2, v2.VersionNumber);
            Assert.Equal(2, fileRepo.GetVersions(uploaded.FileId).Count);

            var (dlStream, meta) = fileService.DownloadFile(manager, uploaded.FileId, 1);
            using (dlStream)
            using (var ms = new MemoryStream())
            {
                dlStream.CopyTo(ms);
                Assert.Equal(pdfV1, ms.ToArray());
                Assert.Equal("policy.pdf", meta.FileName);
            }

            var renamed = fileService.RenameFile(manager, uploaded.FileId, "security_policy.pdf");
            Assert.Equal("security_policy.pdf", renamed.FileName);

            fileService.DeleteFile(manager, uploaded.FileId);
            Assert.Equal(FileStatus.Deleted, fileRepo.GetById(uploaded.FileId)!.Status);
            Assert.Equal(2, fileRepo.GetVersions(uploaded.FileId).Count);
        }
        finally
        {
            if (Directory.Exists(tempStorage)) Directory.Delete(tempStorage, true);
        }
    }

    [Fact]
    public void VaultService_AllowsTopSecretWith10MinuteSessionToken_WithoutResendingOtp()
    {
        var userRepo = new MemUserRepo();
        var vaultRepo = new MemVaultRepo();
        var fileRepo = new MemFileRepo();
        var audit = new AuditLogger(new MemAuditRepo());
        var threat = new ThreatEngine(new MemThreatRepo(), userRepo, new NoOpMail(), audit);
        var guard = new AccessGuard(userRepo, vaultRepo, audit, threat);
        var vaultSvc = new VaultService(vaultRepo, fileRepo, guard, audit, new NoOpOtp());

        var member = userRepo.GetById(4)!;
        var session = new UserSession
        {
            UserId = 4,
            ExpiresAt = DateTime.UtcNow.AddHours(2),
            TopSecretVaultId = 3,
            TopSecretTokenExpiresAt = DateTime.UtcNow.AddMinutes(10)
        };

        // Without OTP or matching vault token, Vault 3 fails
        Assert.Throws<AccessDeniedException>(() => vaultSvc.GetVaultFiles(member, 3, null, null));

        // With 10-minute session grant scoped to Vault 3, succeeds without OTP
        var files = vaultSvc.GetVaultFiles(member, 3, null, session);
        Assert.NotNull(files);
    }

    // ---- In-memory test doubles ----
    private sealed class MemUserRepo : IUserRepository
    {
        private readonly Dictionary<int, User> _users = new()
        {
            [3] = new VaultManager { UserId = 3, FullName = "Mgr", Email = "m@f.local", EmailNormalized = "M@F.LOCAL", RoleId = 3, Status = AccountStatus.Active },
            [4] = new Member { UserId = 4, FullName = "Mem", Email = "u@f.local", EmailNormalized = "U@F.LOCAL", RoleId = 4, Status = AccountStatus.Active }
        };
        public User? GetById(int userId) => _users.GetValueOrDefault(userId);
        public User? GetByEmail(string email) => _users.Values.FirstOrDefault();
        public int Insert(User user) => 99;
        public void Update(User user) { }
        public void UpdatePassword(int userId, byte[] passwordHash, byte[] salt) { }
        public void UpdateStatus(int userId, string status) { }
        public void LockUser(int userId, string? reason) { }
        public void UpdateFailedLoginState(int userId, byte failedAttempts, DateTime? lockoutExpiresAt) { }
        public void UpdateLastLogin(int userId) { }
        public void UpdateThreatScore(int userId, int threatScore) { }
        public void RecordLoginAttempt(int? userId, string email, bool success, string? deviceName, string? ipAddress) { }
        public IReadOnlyList<User> GetAll() => _users.Values.ToList();
        public IReadOnlyList<string> GetUserPermissions(int userId) => new[] { "VAULT_CREATE", "VAULT_UPDATE", "FILE_VIEW", "FILE_UPLOAD", "FILE_DOWNLOAD" };
    }

    private sealed class MemVaultRepo : IVaultRepository
    {
        private readonly List<Vault> _vaults = new()
        {
            new Vault { VaultId = 1, Name = "Normal", Classification = VaultClassification.Normal, OwnerId = 3, IsActive = true },
            new Vault { VaultId = 3, Name = "Exec", Classification = VaultClassification.TopSecret, OwnerId = 1, IsActive = true }
        };
        private readonly List<VaultAccess> _acls = new()
        {
            new VaultAccess { VaultId = 3, UserId = 4, CanView = true, CanDownload = true }
        };
        public Vault? GetById(int vaultId) => _vaults.FirstOrDefault(v => v.VaultId == vaultId);
        public IReadOnlyList<Vault> GetAllVaults() => _vaults;
        public IReadOnlyList<Vault> GetVaultsByOwner(int ownerId) => _vaults.Where(v => v.OwnerId == ownerId).ToList();
        public IReadOnlyList<Vault> GetAccessibleVaults(int userId) => _vaults;
        public int CreateVault(Vault vault) => 10;
        public void UpdateVault(Vault vault) { }
        public VaultAccess? GetAccess(int vaultId, int userId) => _acls.FirstOrDefault(a => a.VaultId == vaultId && a.UserId == userId);
        public IReadOnlyList<VaultAccess> GetAccessList(int vaultId) => _acls.Where(a => a.VaultId == vaultId).ToList();
        public void SetAccess(VaultAccess access) { _acls.Add(access); }
        public void RemoveAccess(int vaultId, int userId) { _acls.RemoveAll(a => a.VaultId == vaultId && a.UserId == userId); }
    }

    private sealed class MemFileRepo : IFileRepository
    {
        private readonly List<VaultFile> _files = new();
        private readonly List<FileVersion> _versions = new();
        public VaultFile? GetById(int fileId) => _files.FirstOrDefault(f => f.FileId == fileId);
        public IReadOnlyList<VaultFile> GetFilesByVault(int vaultId) => _files.Where(f => f.VaultId == vaultId && f.Status == FileStatus.Active).ToList();
        public int InsertFile(VaultFile file)
        {
            file.FileId = _files.Count + 1;
            _files.Add(file);
            _versions.Add(new FileVersion { VersionId = _versions.Count + 1, FileId = file.FileId, VersionNumber = 1, StoredPath = file.StoredPath, FileHash = file.FileHash, SizeBytes = file.SizeBytes, UploadedBy = file.UploadedBy });
            return file.FileId;
        }
        public void UpdateFileName(int fileId, string newFileName) { var f = GetById(fileId); if (f != null) f.FileName = newFileName; }
        public void UpdateFileStatus(int fileId, string status) { var f = GetById(fileId); if (f != null && Enum.TryParse<FileStatus>(status, out var s)) f.Status = s; }
        public void UpdateFileAfterNewVersion(int fileId, string storedFileName, string storedPath, long sizeBytes, byte[] fileHash)
        {
            var f = GetById(fileId);
            if (f != null) { f.StoredFileName = storedFileName; f.StoredPath = storedPath; f.SizeBytes = sizeBytes; f.FileHash = fileHash; }
        }
        public void InsertVersion(FileVersion version) { version.VersionId = _versions.Count + 1; _versions.Add(version); }
        public IReadOnlyList<FileVersion> GetVersions(int fileId) => _versions.Where(v => v.FileId == fileId).OrderByDescending(v => v.VersionNumber).ToList();
    }

    private sealed class MemAuditRepo : IAuditRepository
    {
        private readonly List<AuditEntry> _e = new();
        public long InsertAuditLog(AuditEntry entry) { entry.LogId = _e.Count + 1; _e.Add(entry); return entry.LogId; }
        public AuditEntry? GetLatestEntry() => _e.LastOrDefault();
        public IReadOnlyList<AuditEntry> GetAllChronological() => _e;
        public IReadOnlyList<AuditEntry> GetRecent(int count) => _e;
    }

    private sealed class MemThreatRepo : IThreatRepository
    {
        public void InsertEvent(ThreatEvent threatEvent) { }
        public ThreatRule? GetRule(string eventType) => new() { EventType = eventType, Points = 5, IsEnabled = true };
        public IReadOnlyList<ThreatRule> GetAllRules() => Array.Empty<ThreatRule>();
        public IReadOnlyList<ThreatEvent> GetRecentAllEvents(int count = 100) => Array.Empty<ThreatEvent>();
        public IReadOnlyList<ThreatEvent> GetRecentEvents(int userId, TimeSpan window) => Array.Empty<ThreatEvent>();
        public int GetUserRecentEventCount(int userId, string eventType, TimeSpan window) => 0;
        public void UpdateRule(string eventType, int points, bool isEnabled) { }
    }

    private sealed class NoOpMail : IEmailSender
    {
        public Task SendEmailAsync(string toEmail, string subject, string body, bool isHtml = false) => Task.CompletedTask;
        public Task SendOtpEmailAsync(string toEmail, string fullName, string otpCode, string purpose) => Task.CompletedTask;
        public Task SendSecurityAlertAsync(string toEmail, string adminName, string targetUserEmail, string alertReason, int threatScore) => Task.CompletedTask;
    }

    private sealed class NoOpOtp : IOtpService
    {
        public Task<string> GenerateAndSendOtpAsync(IUserPrincipal user, OtpPurpose purpose, string? destinationEmail = null) => Task.FromResult("000000");
        public bool VerifyOtp(int userId, OtpPurpose purpose, string rawOtpCode) => true;
        public bool CanResendOtp(int userId, OtpPurpose purpose) => true;
    }
}
