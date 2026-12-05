using Fortress.Modules.Module01_UserRoleManagement;
using Fortress.Shared.Constants;
using Fortress.Shared.Contracts;
using Fortress.Shared.Enums;
using Fortress.Shared.Exceptions;
using Fortress.Shared.Utilities;
using Xunit;

namespace Fortress.Tests;

public class Module01_UserRoleManagementTests
{
    [Theory]
    [InlineData(1, typeof(SuperUser), true)]
    [InlineData(2, typeof(SecurityAdmin), false)]
    [InlineData(3, typeof(VaultManager), false)]
    [InlineData(4, typeof(Member), false)]
    [InlineData(5, typeof(Guest), false)]
    [InlineData(6, typeof(Auditor), false)]
    public void UserFactory_CreatesCorrectPolymorphicSubclass(int roleId, Type expectedType, bool expectedSystem)
    {
        var user = UserFactory.CreateUser(
            roleId, 10, "Test User", "u@f.local", "U@F.LOCAL",
            Array.Empty<byte>(), Array.Empty<byte>(),
            AccountStatus.Active, 0, expectedSystem, null, DateTime.UtcNow, null, null);

        Assert.IsType(expectedType, user);
        Assert.NotEmpty(user.GetAllowedMenus());
        Assert.False(string.IsNullOrWhiteSpace(user.GetDashboard().RoleTitle));
    }

    [Fact]
    public void UserService_CreateUser_DuplicateEmail_And_RoleGuards_Work()
    {
        var (svc, users, _, revoker, audit) = BuildService();
        var admin = users.GetById(1)!;
        var member = users.GetById(4)!;

        // Non-admin cannot create accounts
        Assert.Throws<AccessDeniedException>(() =>
            svc.CreateUser(member, new CreateUserRequest("Unauth", "x@fortress.local", "ValidPass@1", 4, null)));

        // Admin creates valid Member
        var created = svc.CreateUser(admin, new CreateUserRequest("Ali Hassan", "ali@fortress.local", "StrongPass@2026!", 4, null));
        Assert.Equal("ali@fortress.local", created.Email);
        Assert.Equal("Member", created.RoleName);
        Assert.Contains(audit.Logs, l => l.Action == "USER_CREATED");

        // Duplicate email throws DUPLICATE_EMAIL FortressException
        var dup = Assert.Throws<FortressException>(() =>
            svc.CreateUser(admin, new CreateUserRequest("Dup", "ALI@fortress.local", "StrongPass@2026!", 4, null)));
        Assert.StartsWith("DUPLICATE_EMAIL:", dup.Message);

        // Super User cannot be locked or demoted
        Assert.Throws<AccessDeniedException>(() => svc.LockUser(admin, 1, "Invalid"));
        Assert.Throws<AccessDeniedException>(() => svc.UpdateUser(admin, 1, new UpdateUserRequest("Admin", 4, "Active", null, null)));

        // Lock member -> revokes sessions; unlock clears state
        svc.LockUser(admin, created.UserId, "Suspicious activity");
        Assert.Equal(created.UserId, revoker.LastRevokedUserId);
        Assert.Equal(AccountStatus.Locked, users.GetById(created.UserId)!.Status);

        svc.UnlockUser(admin, created.UserId, resetThreatScore: true);
        Assert.Equal(AccountStatus.Active, users.GetById(created.UserId)!.Status);
    }

    [Fact]
    public void UserService_UpdateMyProfile_And_RoleMatrix_Work()
    {
        var (svc, users, _, _, _) = BuildService();
        var admin = users.GetById(1)!;
        var member = users.GetById(4)!;

        var updated = svc.UpdateMyProfile(member, new UpdateProfileRequest("Zainab Updated"));
        Assert.Equal("Zainab Updated", updated.FullName);

        var matrix = svc.GetRoleMatrix(admin);
        Assert.Equal(6, matrix.Roles.Count);
        Assert.NotEmpty(matrix.Permissions);
        Assert.Throws<AccessDeniedException>(() => svc.GetRoleMatrix(member));
    }

    private static (UserService Svc, MemUserRepo Users, MemRoleRepo Roles, MemRevoker Revoker, MemAudit Audit) BuildService()
    {
        var users = new MemUserRepo();
        var roles = new MemRoleRepo();
        var revoker = new MemRevoker();
        var audit = new MemAudit();
        var svc = new UserService(users, roles, new AllowPermGuard(), new OkOtp(), revoker, audit);
        return (svc, users, roles, revoker, audit);
    }

    private sealed class MemUserRepo : IUserRepository
    {
        private readonly List<User> _users = new()
        {
            new SuperUser { UserId = 1, FullName = "SU", Email = "admin@fortress.local", EmailNormalized = "ADMIN@FORTRESS.LOCAL", Status = AccountStatus.Active, IsSystemAccount = true },
            new Member { UserId = 4, FullName = "Member", Email = "member@fortress.local", EmailNormalized = "MEMBER@FORTRESS.LOCAL", Status = AccountStatus.Active }
        };
        public User? GetById(int userId) => _users.FirstOrDefault(u => u.UserId == userId);
        public User? GetByEmail(string email) => _users.FirstOrDefault(u => u.EmailNormalized == email.Trim().ToUpperInvariant());
        public int Insert(User user) { user.UserId = _users.Max(u => u.UserId) + 1; _users.Add(user); return user.UserId; }
        public void Update(User user) { }
        public void UpdatePassword(int userId, byte[] passwordHash, byte[] salt) { }
        public void UpdateStatus(int userId, string status) { var u = GetById(userId); if (u != null && Enum.TryParse<AccountStatus>(status, out var s)) u.Status = s; }
        public void LockUser(int userId, string? reason) { var u = GetById(userId); if (u != null && !u.IsSystemAccount) { u.Status = AccountStatus.Locked; u.LockoutReason = reason; } }
        public void UpdateFailedLoginState(int userId, byte failedAttempts, DateTime? lockoutExpiresAt) { var u = GetById(userId); if (u != null) { u.FailedLoginAttempts = failedAttempts; u.LockoutExpiresAt = lockoutExpiresAt; } }
        public void UpdateLastLogin(int userId) { }
        public void UpdateThreatScore(int userId, int threatScore) { var u = GetById(userId); if (u != null) u.ThreatScore = threatScore; }
        public void RecordLoginAttempt(int? userId, string email, bool success, string? deviceName, string? ipAddress) { }
        public IReadOnlyList<User> GetAll() => _users;
        public IReadOnlyList<string> GetUserPermissions(int userId) => userId == 1 ? new[] { PermissionCodes.UserManage, PermissionCodes.UserLock, PermissionCodes.UserUnlock } : new[] { PermissionCodes.FileView };
    }

    private sealed class MemRoleRepo : IRoleRepository
    {
        public IReadOnlyList<Role> GetAllRoles() => Enum.GetValues<UserRole>().Select(r => new Role { RoleId = (int)r, RoleName = RoleNames.FromRoleId((int)r) }).ToList();
        public IReadOnlyList<Permission> GetAllPermissions() => new[] { new Permission { PermissionId = 1, Code = PermissionCodes.UserManage } };
        public Dictionary<int, IReadOnlyList<string>> GetRolePermissionsMap() => new() { [1] = new[] { PermissionCodes.UserManage } };
    }

    private sealed class AllowPermGuard : IAccessGuard
    {
        public bool Check(IUserPrincipal user, string permissionCode, string? resource = null, object? context = null) => user.IsSystemAccount;
    }

    private sealed class OkOtp : IOtpService
    {
        public Task<string> GenerateAndSendOtpAsync(IUserPrincipal user, OtpPurpose purpose, string? destinationEmail = null) => Task.FromResult("654321");
        public bool VerifyOtp(int userId, OtpPurpose purpose, string rawOtpCode) => true;
        public bool CanResendOtp(int userId, OtpPurpose purpose) => true;
    }

    private sealed class MemRevoker : IUserSessionRevoker
    {
        public int? LastRevokedUserId;
        public void RevokeAllForUser(int userId) => LastRevokedUserId = userId;
    }

    private sealed class MemAudit : IAuditLogger
    {
        public readonly List<(int? UserId, string Action)> Logs = new();
        public void Log(int? userId, string action, string? resource, AuditResult result, string? ipOrDevice = null, bool isOverride = false) => Logs.Add((userId, action));
    }
}
