using System.Text;
using Fortress.Modules.Module01_UserRoleManagement;
using Fortress.Modules.Module05_AccessControl;
using Fortress.Modules.Module06_VaultManagement;
using Fortress.Modules.Module07_FileManagement;
using Fortress.Shared.Constants;
using Fortress.Shared.Contracts;
using Fortress.Shared.Enums;
using Fortress.Shared.Exceptions;
using Fortress.Shared.Models;
using Xunit;

namespace Fortress.Tests;

public class Module05_06_07_Tests
{
    [Fact]
    public void Module05_AccessGuard_EnforcesNineStagePipeline()
    {
        var users = new MemUserRepo();
        var vaults = new MemVaultRepo();
        var audit = new MemAudit();
        var threats = new MemThreat();
        var guard = new AccessGuard(users, vaults, audit, threats);

        // 1. Unauthenticated returns false and logs Denied
        Assert.False(guard.Check(null!, PermissionCodes.FileView, "VaultId:1"));

        // 2. PendingVerification user is denied
        var pending = new Member { UserId = 20, Status = AccountStatus.PendingVerification };
        Assert.False(guard.Check(pending, PermissionCodes.FileView, "VaultId:1"));

        // 3. Locked user throws AccountLockedException
        var locked = new Member { UserId = 21, Status = AccountStatus.Locked, ThreatScore = 75 };
        Assert.Throws<AccountLockedException>(() => guard.Check(locked, PermissionCodes.FileView, "VaultId:1"));

        // 4. Expired Guest is denied
        var expiredGuest = new Guest { UserId = 22, Status = AccountStatus.Active, ExpiryDate = DateTime.UtcNow.AddMinutes(-5) };
        Assert.False(guard.Check(expiredGuest, PermissionCodes.FileView, "VaultId:1"));

        // 5. Missing RBAC permission triggers ACCESS_DENIED threat event
        var member = users.GetById(4)!;
        Assert.False(guard.Check(member, PermissionCodes.VaultCreate, "NewVault"));
        Assert.Contains(threats.Events, e => e.EventType == "ACCESS_DENIED");

        // 6. Expired share link triggers EXPIRED_SHARE threat event
        Assert.False(guard.Check(member, PermissionCodes.FileView, "Share:9", new FakeShareLink(9, false)));
        Assert.Contains(threats.Events, e => e.EventType == "EXPIRED_SHARE");

        // 7. Critical threat score (>= 70) blocks active user
        var highRisk = new Member { UserId = 4, Status = AccountStatus.Active, ThreatScore = 70 };
        Assert.False(guard.Check(highRisk, PermissionCodes.FileView, "VaultId:1"));
    }

    [Fact]
    public void Module06_VaultService_EnforcesOwnership_Classification_And_Acls()
    {
        var users = new MemUserRepo();
        var vaults = new MemVaultRepo();
        var files = new MemFileRepo();
        var audit = new MemAudit();
        var threats = new MemThreat();
        var guard = new AccessGuard(users, vaults, audit, threats);
        var svc = new VaultService(vaults, files, guard, audit, new OkOtp());

        var manager = users.GetById(3)!;
        var member = users.GetById(4)!;

        // Member lacks VAULT_CREATE permission
        Assert.Throws<AccessDeniedException>(() => svc.CreateVault(member, "Unauthorized", "Desc", VaultClassification.Normal));

        // VaultManager creates Confidential vault
        var created = svc.CreateVault(manager, "Finance Vault", "Quarterly statements", VaultClassification.Confidential);
        Assert.Equal(VaultClassification.Confidential, created.Classification);
        Assert.Equal(manager.UserId, created.OwnerId);

        // Non-owner cannot grant access
        Assert.Throws<AccessDeniedException>(() => svc.GrantAccess(member, created.VaultId, 4, true, false, false, false));

        // Owner grants read-only view, then revokes
        svc.GrantAccess(manager, created.VaultId, 4, true, false, false, false);
        Assert.True(vaults.GetAccess(created.VaultId, 4)!.CanView);
        svc.RevokeAccess(manager, created.VaultId, 4);
        Assert.Null(vaults.GetAccess(created.VaultId, 4));
    }

    [Fact]
    public void Module07_FileService_ValidatesSignature_ChecksIntegrity_And_SoftDeletes()
    {
        string tempStorage = Path.Combine(Path.GetTempPath(), $"fortress_m7_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempStorage);
        try
        {
            var users = new MemUserRepo();
            var vaults = new MemVaultRepo();
            var files = new MemFileRepo();
            var audit = new MemAudit();
            var threats = new MemThreat();
            var guard = new AccessGuard(users, vaults, audit, threats);
            var fileService = new FileService(files, guard, audit, threats, tempStorage);
            var manager = users.GetById(3)!;

            // Reject disallowed extension
            using var exeStream = new MemoryStream(Encoding.ASCII.GetBytes("MZ..."));
            Assert.Throws<FileValidationException>(() => fileService.UploadFileStream(manager, 1, exeStream, "payload.exe"));

            // Reject spoofed PDF signature
            using var fakePdf = new MemoryStream(Encoding.ASCII.GetBytes("NOT_A_PDF_HEADER"));
            Assert.Throws<FileValidationException>(() => fileService.UploadFileStream(manager, 1, fakePdf, "spoof.pdf"));

            // Upload valid PDF
            byte[] validPdf = Encoding.ASCII.GetBytes("%PDF-1.5\nConfidential Policy");
            using var pdfStream = new MemoryStream(validPdf);
            var saved = fileService.UploadFileStream(manager, 1, pdfStream, "policy.pdf", "application/pdf");
            Assert.Equal("policy.pdf", saved.FileName);
            Assert.Equal(32, saved.FileHash.Length);

            // Download verifies SHA-256 and returns identical bytes
            var (dlStream, meta) = fileService.DownloadFile(manager, saved.FileId);
            using (dlStream)
            using (var ms = new MemoryStream())
            {
                dlStream.CopyTo(ms);
                Assert.Equal(validPdf, ms.ToArray());
                Assert.Equal("policy.pdf", meta.FileName);
            }

            // Detect disk tampering during download
            string diskPath = Path.Combine(tempStorage, saved.StoredPath);
            File.AppendAllText(diskPath, "TAMPERED");
            Assert.Throws<FortressException>(() => fileService.DownloadFile(manager, saved.FileId));

            // Soft delete marks status Deleted
            fileService.DeleteFile(manager, saved.FileId);
            Assert.Equal(FileStatus.Deleted, files.GetById(saved.FileId)!.Status);
        }
        finally
        {
            if (Directory.Exists(tempStorage)) Directory.Delete(tempStorage, true);
        }
    }

    private sealed class FakeShareLink : IShareLinkCheck
    {
        private readonly bool _valid;
        public FakeShareLink(int linkId, bool valid) { LinkId = linkId; _valid = valid; }
        public int LinkId { get; }
        public bool IsValid() => _valid;
    }

    private sealed class MemUserRepo : IUserRepository
    {
        private readonly Dictionary<int, User> _users = new()
        {
            [3] = new VaultManager { UserId = 3, FullName = "Manager", Email = "mgr@f.local", EmailNormalized = "MGR@F.LOCAL", RoleId = 3, Status = AccountStatus.Active },
            [4] = new Member { UserId = 4, FullName = "Member", Email = "mem@f.local", EmailNormalized = "MEM@F.LOCAL", RoleId = 4, Status = AccountStatus.Active }
        };

        public User? GetById(int userId) => _users.GetValueOrDefault(userId);
        public User? GetByEmail(string email) => null;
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
        public IReadOnlyList<string> GetUserPermissions(int userId) =>
            userId == 3
                ? new[] { PermissionCodes.VaultCreate, PermissionCodes.VaultUpdate, PermissionCodes.FileView, PermissionCodes.FileUpload, PermissionCodes.FileDownload }
                : new[] { PermissionCodes.FileView, PermissionCodes.FileDownload };
    }

    private sealed class MemVaultRepo : IVaultRepository
    {
        private readonly List<Vault> _vaults = new()
        {
            new Vault { VaultId = 1, Name = "Main", Classification = VaultClassification.Normal, OwnerId = 3, IsActive = true }
        };
        private readonly List<VaultAccess> _acls = new();

        public Vault? GetById(int vaultId) => _vaults.FirstOrDefault(v => v.VaultId == vaultId);
        public IReadOnlyList<Vault> GetAllVaults() => _vaults;
        public IReadOnlyList<Vault> GetVaultsByOwner(int ownerId) => _vaults.Where(v => v.OwnerId == ownerId).ToList();
        public IReadOnlyList<Vault> GetAccessibleVaults(int userId) => _vaults;
        public int CreateVault(Vault vault) { vault.VaultId = _vaults.Count + 1; _vaults.Add(vault); return vault.VaultId; }
        public void UpdateVault(Vault vault) { }
        public VaultAccess? GetAccess(int vaultId, int userId) => _acls.FirstOrDefault(a => a.VaultId == vaultId && a.UserId == userId);
        public IReadOnlyList<VaultAccess> GetAccessList(int vaultId) => _acls.Where(a => a.VaultId == vaultId).ToList();
        public void SetAccess(VaultAccess access) { _acls.RemoveAll(a => a.VaultId == access.VaultId && a.UserId == access.UserId); _acls.Add(access); }
        public void RemoveAccess(int vaultId, int userId) => _acls.RemoveAll(a => a.VaultId == vaultId && a.UserId == userId);
    }

    private sealed class MemFileRepo : IFileRepository
    {
        private readonly List<VaultFile> _files = new();
        private readonly List<FileVersion> _versions = new();

        public VaultFile? GetById(int fileId) => _files.FirstOrDefault(f => f.FileId == fileId);
        public IReadOnlyList<VaultFile> GetFilesByVault(int vaultId) => _files.Where(f => f.VaultId == vaultId && f.Status == FileStatus.Active).ToList();
        public int InsertFile(VaultFile file) { file.FileId = _files.Count + 1; _files.Add(file); return file.FileId; }
        public void UpdateFileName(int fileId, string newFileName) { var f = GetById(fileId); if (f != null) f.FileName = newFileName; }
        public void UpdateFileStatus(int fileId, string status) { var f = GetById(fileId); if (f != null && Enum.TryParse<FileStatus>(status, out var s)) f.Status = s; }
        public void UpdateFileAfterNewVersion(int fileId, string storedFileName, string storedPath, long sizeBytes, byte[] fileHash) { }
        public void InsertVersion(FileVersion version) => _versions.Add(version);
        public IReadOnlyList<FileVersion> GetVersions(int fileId) => _versions.Where(v => v.FileId == fileId).ToList();
    }

    private sealed class MemAudit : IAuditLogger
    {
        public void Log(int? userId, string action, string? resource, AuditResult result, string? ipOrDevice = null, bool isOverride = false) { }
    }

    private sealed class MemThreat : IThreatEngine
    {
        public readonly List<(string EventType, string? Description)> Events = new();
        public void RecordEvent(int userId, string eventType, string? description = null) => Events.Add((eventType, description));
        public int CalculateThreatScore(int userId) => 0;
        public void ApplyDecay(int userId, int points = 5) { }
        public ThreatLevel GetThreatLevel(int threatScore) => ThreatLevel.Normal;
    }

    private sealed class OkOtp : IOtpService
    {
        public Task<string> GenerateAndSendOtpAsync(IUserPrincipal user, OtpPurpose purpose, string? destinationEmail = null) => Task.FromResult("123456");
        public bool VerifyOtp(int userId, OtpPurpose purpose, string rawOtpCode) => true;
        public bool CanResendOtp(int userId, OtpPurpose purpose) => true;
    }
}
