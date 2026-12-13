using System.Collections.Concurrent;
using Fortress.Core.Interfaces;
using Fortress.Core.Models.Domain;
using Fortress.Modules.Module01_UserRoleManagement;
using Fortress.Modules.Module05_AccessControl;
using Fortress.Modules.Module06_VaultManagement;
using Fortress.Modules.Module07_FileManagement;
using Fortress.Services.Audit;
using Fortress.Shared.Constants;
using Fortress.Shared.Contracts;
using Fortress.Shared.Enums;
using Fortress.Shared.Models;
using Fortress.Shared.Utilities;
using Xunit;

namespace Fortress.Tests;

public class AuditHashChainAndOverrideTests
{
    [Fact]
    public void AuditLogger_BoundsLongFieldsBeforeHashing_ChainRemainsIntact()
    {
        var repo = new TruncatingAuditRepo();
        var logger = new AuditLogger(repo);

        string longResource = "Purpose:LOGIN|" + new string('X', 450);
        string longIp = "BrowserAgent/" + new string('Y', 220);

        logger.Log(1, "EMAIL_DELIVERY_FAILED", longResource, AuditResult.Denied, longIp);
        logger.Log(1, "LOGIN_SUCCESS", "admin@fortress.local", AuditResult.Allowed, "Desktop");

        var report = logger.VerifyChainDetailed();

        Assert.True(report.IsValid);
        Assert.Equal("ChainIntact", report.Status);
        Assert.Equal(2, report.TotalChecked);
        Assert.Equal(0, report.BrokenCount);
        Assert.Equal(250, repo.Entries[0].Resource!.Length);
        Assert.Equal(150, repo.Entries[0].IpOrDevice!.Length);
    }

    [Fact]
    public async Task AuditLogger_ConcurrentScopedInstances_MaintainUnbrokenPrevHashChain()
    {
        var repo = new TruncatingAuditRepo();

        // Simulate 25 concurrent HTTP requests each resolving its own scoped AuditLogger
        var tasks = Enumerable.Range(1, 25).Select(i => Task.Run(() =>
        {
            var scopedLogger = new AuditLogger(repo);
            scopedLogger.Log(1, $"CONCURRENT_ACTION_{i}", $"Resource:{i}", AuditResult.Allowed, "ParallelTest");
        }));

        await Task.WhenAll(tasks);

        var verifier = new AuditLogger(repo);
        var report = verifier.VerifyChainDetailed();

        Assert.True(report.IsValid);
        Assert.Equal("ChainIntact", report.Status);
        Assert.Equal(25, report.TotalChecked);
        Assert.Equal(0, report.BrokenCount);
    }

    [Fact]
    public void AuditLogger_VerifyChainDetailed_ReportsMultipleBreaksAcrossHistory()
    {
        var repo = new TruncatingAuditRepo();
        var logger = new AuditLogger(repo);

        logger.Log(1, "ACTION_1", "R1", AuditResult.Allowed);
        logger.Log(1, "ACTION_2", "R2", AuditResult.Allowed);
        logger.Log(1, "ACTION_3", "R3", AuditResult.Allowed);
        logger.Log(1, "ACTION_4", "R4", AuditResult.Allowed);

        // Tamper with rows #2 and #4
        repo.Entries[1].Resource = "TAMPERED_R2";
        repo.Entries[3].Action = "TAMPERED_ACTION_4";

        var report = logger.VerifyChainDetailed();

        Assert.False(report.IsValid);
        Assert.Equal("TamperingDetected", report.Status);
        Assert.Equal(2, report.TamperedLogId);
        Assert.Equal(4, report.TotalChecked);
        Assert.Equal(2, report.BrokenCount);
        Assert.Equal(new long[] { 2, 4 }, report.BrokenLogIds);
    }

    [Fact]
    public void AccessGuard_SetsIsOverrideOnlyWhenSuperUserBypassesRestriction()
    {
        var superUser = new SuperUser
        {
            UserId = 1, FullName = "Super", Email = "admin@fortress.local",
            EmailNormalized = "ADMIN@FORTRESS.LOCAL", RoleId = 1, Status = AccountStatus.Active, IsSystemAccount = true
        };
        var vaultOwnerByOther = new Vault { VaultId = 10, Name = "Team Vault", Classification = VaultClassification.TopSecret, OwnerId = 3, IsActive = true };
        var ownNormalVault = new Vault { VaultId = 11, Name = "Own Normal", Classification = VaultClassification.Normal, OwnerId = 1, IsActive = true };

        var repo = new TruncatingAuditRepo();
        var logger = new AuditLogger(repo);
        var userRepo = new StubUserRepo(superUser);
        var vaultRepo = new StubVaultRepo(vaultOwnerByOther, ownNormalVault);
        var threatEngine = new NoOpThreatEngine();
        var guard = new AccessGuard(userRepo, vaultRepo, logger, threatEngine);

        // 1. Routine SuperUser read (AUDIT_VIEW) -> NOT an override
        Assert.True(guard.Check(superUser, PermissionCodes.AuditView, "AuditLog:Read"));
        Assert.False(repo.Entries.Last().IsOverride);

        // 2. SuperUser accessing own Normal vault -> NOT an override
        Assert.True(guard.Check(superUser, PermissionCodes.FileView, "VaultId:11", new VaultAccessContext { VaultId = 11, RequestedAction = "VIEW" }));
        Assert.False(repo.Entries.Last().IsOverride);

        // 3. SuperUser bypassing VaultAccess & TopSecret OTP on someone else's vault -> IS an override
        Assert.True(guard.Check(superUser, PermissionCodes.FileView, "VaultId:10", new VaultAccessContext { VaultId = 10, RequestedAction = "VIEW", IsOtpVerifiedForTopSecret = false }));
        Assert.True(repo.Entries.Last().IsOverride);
    }

    [Fact]
    public void FileService_VerifyFileIntegrity_DetectsIntactAndTamperedDiskFiles()
    {
        string tempRoot = Path.Combine(Path.GetTempPath(), "FortressIntegrityTest_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempRoot);
        try
        {
            var member = new Member
            {
                UserId = 4, FullName = "Member", Email = "m@fortress.local",
                EmailNormalized = "M@FORTRESS.LOCAL", RoleId = 4, Status = AccountStatus.Active, IsSystemAccount = false
            };
            var vault = new Vault { VaultId = 5, Name = "Docs", Classification = VaultClassification.Normal, OwnerId = 4, IsActive = true };

            var auditRepo = new TruncatingAuditRepo();
            var logger = new AuditLogger(auditRepo);
            var fileRepo = new InMemFileRepo();
            var guard = new AccessGuard(new StubUserRepo(member), new StubVaultRepo(vault), logger, new NoOpThreatEngine());
            var fileService = new FileService(fileRepo, guard, logger, new NoOpThreatEngine(), tempRoot);

            byte[] content = System.Text.Encoding.UTF8.GetBytes("Quarterly financial report contents");
            using var ms = new MemoryStream(content);
            var saved = fileService.UploadFileStream(member, 5, ms, "report.txt", "text/plain");

            // 1. Untampered file -> Verified
            var intactResult = fileService.VerifyFileIntegrity(member, saved.FileId);
            Assert.True(intactResult.IsIntact);
            Assert.Equal("Verified", intactResult.Status);
            Assert.Equal(CryptoHelper.ToHexString(CryptoHelper.ComputeSha256(content)), intactResult.ActualHashHex);

            // 2. Tamper with physical file on disk
            string diskPath = Path.Combine(tempRoot, saved.StoredPath);
            File.WriteAllText(diskPath, "TAMPERED BY ATTACKER");

            var tamperedResult = fileService.VerifyFileIntegrity(member, saved.FileId);
            Assert.False(tamperedResult.IsIntact);
            Assert.Equal("Tampered", tamperedResult.Status);
            Assert.Contains(auditRepo.Entries, e => e.Action == "FILE_INTEGRITY_TAMPERED" && e.Result == AuditResult.Denied);
        }
        finally
        {
            if (Directory.Exists(tempRoot))
                Directory.Delete(tempRoot, recursive: true);
        }
    }

    private sealed class TruncatingAuditRepo : IAuditRepository
    {
        private readonly object _dbLock = new();
        public readonly List<AuditEntry> Entries = new();

        public long InsertAuditLog(AuditEntry entry)
        {
            lock (_dbLock)
            {
                // Mimic SQL Server NVARCHAR(100/250/150) column sizes
                entry.Action = entry.Action.Length <= 100 ? entry.Action : entry.Action[..100];
                if (entry.Resource != null && entry.Resource.Length > 250) entry.Resource = entry.Resource[..250];
                if (entry.IpOrDevice != null && entry.IpOrDevice.Length > 150) entry.IpOrDevice = entry.IpOrDevice[..150];
                entry.LogId = Entries.Count + 1;
                Entries.Add(entry);
                return entry.LogId;
            }
        }

        public AuditEntry? GetLatestEntry()
        {
            lock (_dbLock) return Entries.LastOrDefault();
        }

        public IReadOnlyList<AuditEntry> GetAllChronological()
        {
            lock (_dbLock) return Entries.ToList();
        }

        public IReadOnlyList<AuditEntry> GetRecent(int count)
        {
            lock (_dbLock) return Entries.TakeLast(count).Reverse().ToList();
        }
    }

    private sealed class StubUserRepo : IUserRepository
    {
        private readonly User _user;
        public StubUserRepo(User user) => _user = user;
        public User? GetById(int userId) => userId == _user.UserId ? _user : null;
        public User? GetByEmail(string email) => _user;
        public int Insert(User user) => user.UserId;
        public void Update(User user) { }
        public void UpdatePassword(int userId, byte[] passwordHash, byte[] salt) { }
        public void UpdateStatus(int userId, string status) { }
        public void LockUser(int userId, string? reason) { }
        public void UpdateFailedLoginState(int userId, byte failedAttempts, DateTime? lockoutExpiresAt) { }
        public void UpdateLastLogin(int userId) { }
        public void UpdateThreatScore(int userId, int threatScore) { }
        public void RecordLoginAttempt(int? userId, string email, bool success, string? deviceName, string? ipAddress) { }
        public IReadOnlyList<User> GetAll() => new[] { _user };
        public IReadOnlyList<string> GetUserPermissions(int userId) => new[]
        {
            PermissionCodes.UserManage, PermissionCodes.AuditView, PermissionCodes.AuditVerify,
            PermissionCodes.FileView, PermissionCodes.FileUpload, PermissionCodes.FileDownload
        };
    }

    private sealed class StubVaultRepo : IVaultRepository
    {
        private readonly Dictionary<int, Vault> _vaults;
        public StubVaultRepo(params Vault[] vaults) => _vaults = vaults.ToDictionary(v => v.VaultId, v => v);
        public Vault? GetById(int vaultId) => _vaults.GetValueOrDefault(vaultId);
        public IReadOnlyList<Vault> GetAllVaults() => _vaults.Values.ToList();
        public IReadOnlyList<Vault> GetVaultsByOwner(int ownerId) => _vaults.Values.Where(v => v.OwnerId == ownerId).ToList();
        public IReadOnlyList<Vault> GetAccessibleVaults(int userId) => _vaults.Values.ToList();
        public int CreateVault(Vault vault) => vault.VaultId;
        public void UpdateVault(Vault vault) { }
        public VaultAccess? GetAccess(int vaultId, int userId) => null;
        public IReadOnlyList<VaultAccess> GetAccessList(int vaultId) => Array.Empty<VaultAccess>();
        public void SetAccess(VaultAccess access) { }
        public void RemoveAccess(int vaultId, int userId) { }
    }

    private sealed class InMemFileRepo : IFileRepository
    {
        private readonly List<VaultFile> _files = new();
        private readonly List<FileVersion> _versions = new();
        public VaultFile? GetById(int fileId) => _files.FirstOrDefault(f => f.FileId == fileId);
        public IReadOnlyList<VaultFile> GetFilesByVault(int vaultId) => _files.Where(f => f.VaultId == vaultId).ToList();
        public int InsertFile(VaultFile file)
        {
            file.FileId = _files.Count + 1;
            _files.Add(file);
            _versions.Add(new FileVersion
            {
                VersionId = _versions.Count + 1, FileId = file.FileId, VersionNumber = 1,
                StoredPath = file.StoredPath, FileHash = file.FileHash, SizeBytes = file.SizeBytes,
                UploadedBy = file.UploadedBy, UploadedAt = file.UploadedAt
            });
            return file.FileId;
        }
        public void UpdateFileName(int fileId, string newFileName) { }
        public void UpdateFileStatus(int fileId, string status) { }
        public void UpdateFileAfterNewVersion(int fileId, string storedFileName, string storedPath, long sizeBytes, byte[] fileHash) { }
        public void InsertVersion(FileVersion version) => _versions.Add(version);
        public IReadOnlyList<FileVersion> GetVersions(int fileId) => _versions.Where(v => v.FileId == fileId).ToList();
    }

    private sealed class NoOpThreatEngine : IThreatEngine
    {
        public void RecordEvent(int userId, string eventType, string? description = null) { }
        public int CalculateThreatScore(int userId) => 0;
        public void ApplyDecay(int userId, int points = 5) { }
        public ThreatLevel GetThreatLevel(int threatScore) => ThreatLevel.Normal;
    }
}
