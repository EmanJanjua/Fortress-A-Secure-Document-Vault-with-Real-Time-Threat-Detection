using Fortress.Api.Controllers;
using Fortress.Api.Middleware;
using Fortress.Core.Interfaces;
using Fortress.Core.Models.Domain;
using Fortress.Modules.Module01_UserRoleManagement;
using Fortress.Modules.Module02_Authentication;
using Fortress.Modules.Module05_AccessControl;
using Fortress.Modules.Module06_VaultManagement;
using Fortress.Modules.Module07_FileManagement;
using Fortress.Modules.Module10_GuestManagement;
using Fortress.Services.Audit;
using Fortress.Services.Authentication;
using Fortress.Services.Dashboards;
using Fortress.Services.Sharing;
using Fortress.Services.Threat;
using Fortress.Shared.Contracts;
using Fortress.Shared.Database;
using Fortress.Shared.Enums;
using Fortress.Shared.Exceptions;
using Fortress.Shared.Models;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Xunit;

namespace Fortress.Tests;

public class SuperUserAuthAndApprovalTests
{
    [Fact]
    public async Task EndToEnd_SuperUserBootstrap_SystemIdLogin_PasswordRotation_AndApprovalWorkflow()
    {
        var userRepo = new InMemUserRepo();
        var roleRepo = new InMemRoleRepo();
        var auditRepo = new InMemAuditRepo();
        var audit = new AuditLogger(auditRepo);
        var threatRepo = new InMemThreatRepo();
        var threatEngine = new ThreatEngine(threatRepo, userRepo, new NoOpEmail(), audit);
        var guard = new AccessGuard(userRepo, new EmptyVaultRepo(), audit, threatEngine);
        var otpSvc = new MemOtpService();
        var sessRepo = new InMemSessRepo();
        var revoker = new InMemRevoker(sessRepo);

        var authSvc = new AuthenticationService(userRepo, otpSvc, threatEngine, audit, sessRepo);
        var userSvc = new UserService(userRepo, roleRepo, guard, otpSvc, revoker, audit);

        // 1. Initial Super User Bootstrap (only once)
        Assert.False(authSvc.IsSuperUserBootstrapped());
        var bootstrapUser = authSvc.BootstrapSuperUser("Amna Admin", "SYS-ADMIN-001", "TempPass@2026!", "admin@fortress.local");
        Assert.Equal((int)UserRole.SuperUser, bootstrapUser.RoleId);
        Assert.True(bootstrapUser.IsSystemAccount);
        Assert.False(bootstrapUser.MustChangePassword);
        Assert.Equal("SYS-ADMIN-001", bootstrapUser.SystemId);
        Assert.True(authSvc.IsSuperUserBootstrapped());

        // Simulate temporary seeded password requiring first-login rotation (Migration 003 behavior)
        userRepo.UpdateMustChangePassword(bootstrapUser.UserId, true);

        // Second bootstrap attempt is blocked
        var dupEx = Assert.Throws<FortressException>(() =>
            authSvc.BootstrapSuperUser("Second Admin", "SYS-ADMIN-002", "AnotherPass@2026!", null));
        Assert.Contains("DUPLICATE_BOOTSTRAP", dupEx.Message);

        // Super User cannot log in via regular email login portal
        await Assert.ThrowsAsync<AccessDeniedException>(() =>
            authSvc.InitiateLoginAsync("admin@fortress.local", "TempPass@2026!", "Browser", "127.0.0.1"));

        // 2. Super User System ID login + initial password change requirement
        var (loggedSuperUser, rawSessionToken, session) =
            authSvc.LoginSuperUserBySystemId("sys-admin-001", "TempPass@2026!", "Edge", "127.0.0.1");
        Assert.Equal(bootstrapUser.UserId, loggedSuperUser.UserId);
        Assert.True(loggedSuperUser.MustChangePassword);
        Assert.NotEmpty(rawSessionToken);
        Assert.True(session.IsActive());

        // SessionAuthMiddleware enforces 403 MUST_CHANGE_PASSWORD before rotation
        var middleware = new SessionAuthMiddleware(_ => Task.CompletedTask);
        var blockedCtx = new DefaultHttpContext();
        blockedCtx.Request.Path = "/api/users";
        blockedCtx.Request.Headers.Authorization = $"Bearer {rawSessionToken}";
        blockedCtx.Response.Body = new MemoryStream();
        await middleware.InvokeAsync(blockedCtx, sessRepo, userRepo);
        Assert.Equal(StatusCodes.Status403Forbidden, blockedCtx.Response.StatusCode);

        // Rotate initial password -> clears MustChangePassword
        var rotated = authSvc.ChangeInitialSuperUserPassword(loggedSuperUser, "TempPass@2026!", "NewStrong@2026!");
        Assert.False(rotated.MustChangePassword);
        Assert.Contains(auditRepo.GetAllChronological(), e => e.Action == "SUPERUSER_INITIAL_PASSWORD_CHANGED");

        // Authenticated Super User can later change password via current password without Email OTP
        rotated = authSvc.ChangeRequiredPassword(rotated, "NewStrong@2026!", "EvenNewer@2026!");
        Assert.False(rotated.MustChangePassword);
        Assert.Contains(auditRepo.GetAllChronological(), e => e.Action == "SUPERUSER_PASSWORD_CHANGED");

        // Super User Email OTP password reset is disabled and audited
        await authSvc.InitiatePasswordResetAsync("admin@fortress.local");
        Assert.Throws<AccessDeniedException>(() =>
            authSvc.CompletePasswordReset("admin@fortress.local", "654321", "HijackAttempt@2026!"));
        Assert.Contains(auditRepo.GetAllChronological(), e => e.Action == "PASSWORD_RESET_BLOCKED_SYSTEM_ACCOUNT" && e.Result == AuditResult.Denied);

        // 3 & 4. Regular user public registration -> PendingVerification -> Email OTP -> PendingApproval
        var pendingUser = await authSvc.RegisterAsync("Ayesha Member", "ayesha@org.local");
        Assert.Equal(AccountStatus.PendingVerification, pendingUser.Status);
        string regOtp = otpSvc.LastCodeFor(pendingUser.UserId, OtpPurpose.REGISTER);
        var (verified, ayeshaSetupToken, _, _) = authSvc.VerifyRegistrationOtpWithSetupToken(pendingUser.UserId, regOtp);
        Assert.True(verified);
        Assert.NotNull(ayeshaSetupToken);
        Assert.Equal(AccountStatus.PendingApproval, userRepo.GetById(pendingUser.UserId)!.Status);

        // PendingApproval user cannot log in or set permanent password yet
        await Assert.ThrowsAsync<AccessDeniedException>(() =>
            authSvc.InitiateLoginAsync("ayesha@org.local", "MemberPass@2026!", "Chrome", "127.0.0.1"));
        Assert.Throws<AccessDeniedException>(() =>
            authSvc.CompleteApprovedRegistration("ayesha@org.local", ayeshaSetupToken, "MemberPass@2026!"));

        // 5. Super User views pending registrations & assigns Member role (4) -> ApprovedPendingPassword
        var pendingList = userSvc.GetPendingRegistrations(rotated);
        Assert.Contains(pendingList, u => u.UserId == pendingUser.UserId);

        // Cannot assign Super User role (1) to another user
        Assert.Throws<ArgumentException>(() => userSvc.ApproveRegistration(rotated, pendingUser.UserId, (int)UserRole.SuperUser));

        var approvedMemberResp = userSvc.ApproveRegistration(rotated, pendingUser.UserId, (int)UserRole.Member);
        Assert.Equal(AccountStatus.ApprovedPendingPassword.ToString(), approvedMemberResp.Status);
        Assert.Equal((int)UserRole.Member, approvedMemberResp.RoleId);
        Assert.Equal(rotated.UserId, approvedMemberResp.ApprovedBy);

        // User completes password setup -> Active with preserved RoleId
        var (activatedMember, _, _) = authSvc.CompleteApprovedRegistration("ayesha@org.local", ayeshaSetupToken, "MemberPass@2026!", "Chrome", "127.0.0.1");
        Assert.Equal(AccountStatus.Active, activatedMember.Status);
        Assert.Equal((int)UserRole.Member, activatedMember.RoleId);

        // 6 & 7. Approved Member logs in -> routed to Member Dashboard
        var memberInit = await authSvc.InitiateLoginAsync("ayesha@org.local", "MemberPass@2026!", "Chrome", "127.0.0.1");
        string loginOtp = otpSvc.LastCodeFor(memberInit.UserId, OtpPurpose.LOGIN);
        var (authedMember, _, _) = authSvc.CompleteLoginSession(memberInit.UserId, loginOtp, "Chrome", "127.0.0.1");
        Assert.Equal("pages/dashboards/member-dashboard.html", AuthenticationWorkflow.GetDashboardRouteForRole(authedMember.RoleId));

        // 8. Second user approved as Auditor (6) -> completes password -> routed to Auditor Dashboard
        var audPending = await authSvc.RegisterAsync("Bilal Auditor", "bilal@org.local");
        var (audOk, audSetupToken, _, _) = authSvc.VerifyRegistrationOtpWithSetupToken(audPending.UserId, otpSvc.LastCodeFor(audPending.UserId, OtpPurpose.REGISTER));
        Assert.True(audOk);
        var approvedAuditorResp = userSvc.ApproveRegistration(rotated, audPending.UserId, (int)UserRole.Auditor);
        var (activatedAud, _, _) = authSvc.CompleteApprovedRegistration("bilal@org.local", audSetupToken, "AuditorPass@2026!");
        Assert.Equal((int)UserRole.Auditor, activatedAud.RoleId);
        Assert.Equal("pages/dashboards/auditor-dashboard.html", AuthenticationWorkflow.GetDashboardRouteForRole(approvedAuditorResp.RoleId));

        // Audit chain covers all bootstrap / registration / approval / rotation events intact
        Assert.True(audit.VerifyChain().IsValid);
    }

    [Fact]
    public async Task RoleBasedDashboardRouting_Authorization_AndAccountStatusEnforcement()
    {
        var userRepo = new InMemUserRepo();
        var roleRepo = new InMemRoleRepo();
        var audit = new AuditLogger(new InMemAuditRepo());
        var threatEngine = new ThreatEngine(new InMemThreatRepo(), userRepo, new NoOpEmail(), audit);
        var guard = new AccessGuard(userRepo, new EmptyVaultRepo(), audit, threatEngine);
        var otpSvc = new MemOtpService();
        var sessRepo = new InMemSessRepo();
        var userSvc = new UserService(userRepo, roleRepo, guard, otpSvc, new InMemRevoker(sessRepo), audit);
        var authSvc = new AuthenticationService(userRepo, otpSvc, threatEngine, audit, sessRepo);

        // Verify all 6 RoleIds map strictly to their 6 dashboards
        Assert.Equal("pages/dashboards/superuser-dashboard.html", AuthenticationWorkflow.GetDashboardRouteForRole((int)UserRole.SuperUser));
        Assert.Equal("pages/dashboards/security-admin-dashboard.html", AuthenticationWorkflow.GetDashboardRouteForRole((int)UserRole.SecurityAdmin));
        Assert.Equal("pages/dashboards/vault-manager-dashboard.html", AuthenticationWorkflow.GetDashboardRouteForRole((int)UserRole.VaultManager));
        Assert.Equal("pages/dashboards/member-dashboard.html", AuthenticationWorkflow.GetDashboardRouteForRole((int)UserRole.Member));
        Assert.Equal("pages/dashboards/guest-dashboard.html", AuthenticationWorkflow.GetDashboardRouteForRole((int)UserRole.Guest));
        Assert.Equal("pages/dashboards/auditor-dashboard.html", AuthenticationWorkflow.GetDashboardRouteForRole((int)UserRole.Auditor));

        var superUser = authSvc.BootstrapSuperUser("Super User", "SYS-ADMIN-001", "Strong@2026!");
        superUser.MustChangePassword = false;

        // Rejected user cannot log in
        var u1 = await authSvc.RegisterAsync("Pending User", "u1@org.local", "Pass@2026!");
        Assert.True(authSvc.VerifyRegistrationOtp(u1.UserId, otpSvc.LastCodeFor(u1.UserId, OtpPurpose.REGISTER)));
        userSvc.RejectRegistration(superUser, u1.UserId, "Unrecognized contractor");
        Assert.Equal(AccountStatus.Rejected, userRepo.GetById(u1.UserId)!.Status);
        await Assert.ThrowsAsync<AccessDeniedException>(() => authSvc.InitiateLoginAsync("u1@org.local", "Pass@2026!", "PC", "127.0.0.1"));

        // Deactivated (Disabled) and Locked accounts cannot log in
        var u2 = await authSvc.RegisterAsync("Target User", "u2@org.local");
        var (_, u2Token, _, _) = authSvc.VerifyRegistrationOtpWithSetupToken(u2.UserId, otpSvc.LastCodeFor(u2.UserId, OtpPurpose.REGISTER));
        userSvc.ApproveRegistration(superUser, u2.UserId, (int)UserRole.Member);
        var (activeMember, _, _) = authSvc.CompleteApprovedRegistration("u2@org.local", u2Token, "Pass@2026!");

        userSvc.DeactivateUser(superUser, activeMember.UserId);
        Assert.Equal(AccountStatus.Disabled, userRepo.GetById(activeMember.UserId)!.Status);
        await Assert.ThrowsAsync<AccessDeniedException>(() => authSvc.InitiateLoginAsync("u2@org.local", "Pass@2026!", "PC", "127.0.0.1"));

        userSvc.ActivateUser(superUser, activeMember.UserId);
        Assert.Equal(AccountStatus.Active, userRepo.GetById(activeMember.UserId)!.Status);

        userRepo.LockUser(activeMember.UserId, "Brute force simulation");
        await Assert.ThrowsAsync<AccountLockedException>(() => authSvc.InitiateLoginAsync("u2@org.local", "Pass@2026!", "PC", "127.0.0.1"));
        Assert.Throws<AccountLockedException>(() => userSvc.ApproveRegistration(activeMember, u1.UserId, (int)UserRole.Member));

        // Re-activate Member; active Member still cannot approve or change roles
        userSvc.ActivateUser(superUser, activeMember.UserId);
        Assert.Throws<AccessDeniedException>(() => userSvc.ApproveRegistration(activeMember, u1.UserId, (int)UserRole.Member));

        // Delegated non-system admin requires Step-Up OTP for role assignment
        var delegatedAdmin = new SecurityAdmin
        {
            FullName = "Delegated Admin",
            Email = "delegated@org.local",
            EmailNormalized = "DELEGATED@ORG.LOCAL",
            RoleId = (int)UserRole.SecurityAdmin,
            Status = AccountStatus.Active,
            IsSystemAccount = false
        };
        userRepo.Seed(delegatedAdmin, overridePerms: new[] { "USER_MANAGE", "ROLE_CHANGE" });
        Assert.Throws<AccessDeniedException>(() => userSvc.ApproveRegistration(delegatedAdmin, u1.UserId, (int)UserRole.Member));

        // Super User cannot be deactivated or demoted
        Assert.Throws<AccessDeniedException>(() => userSvc.DeactivateUser(superUser, superUser.UserId));
        Assert.Throws<AccessDeniedException>(() => userSvc.UpdateUser(superUser, superUser.UserId,
            new UpdateUserRequest("Super User", (int)UserRole.Member, "Active", null, null)));

        // DashboardsController denies mismatched expectedRoleId (URL spoofing protection)
        var dashCtrl = new DashboardsController(new DashboardService(
            new DatabaseConnection("Server=localhost;Database=FortressDB;Trusted_Connection=True;"),
            userRepo, new EmptyVaultRepo(), new InMemAuditRepo(), new EmptyShareRepo(), new InMemNotifRepo()))
        {
            ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext() }
        };
        dashCtrl.HttpContext.Items[HttpContextAuthExtensions.UserItemKey] = activeMember;

        var mismatch = Assert.IsType<ObjectResult>(dashCtrl.GetOverview(expectedRoleId: (int)UserRole.SuperUser));
        Assert.Equal(StatusCodes.Status403Forbidden, mismatch.StatusCode);
    }

    [Fact]
    public async Task GuestWorkflow_EnforcesInvitationAndExpiryOnLogin()
    {
        var userRepo = new InMemUserRepo();
        var vaultRepo = new SingleVaultRepo();
        var fileRepo = new SingleFileRepo();
        var shareRepo = new MemShareRepo();
        var invRepo = new MemInvRepo();
        var sessRepo = new InMemSessRepo();
        var notifRepo = new InMemNotifRepo();
        var audit = new AuditLogger(new InMemAuditRepo());
        var threat = new ThreatEngine(new InMemThreatRepo(), userRepo, new NoOpEmail(), audit);
        var guard = new AccessGuard(userRepo, vaultRepo, audit, threat);
        var shareSvc = new ShareService(shareRepo, fileRepo, guard, audit, new AlwaysOkOtp());
        var guestSvc = new GuestService(invRepo, shareRepo, shareSvc, userRepo, vaultRepo, fileRepo, sessRepo, notifRepo, new NoOpEmail(), audit);
        var authSvc = new AuthenticationService(userRepo, new MemOtpService(), threat, audit, sessRepo);

        var manager = new VaultManager
        {
            UserId = 3, FullName = "Mgr", Email = "mgr@f.local", EmailNormalized = "MGR@F.LOCAL",
            RoleId = (int)UserRole.VaultManager, Status = AccountStatus.Active
        };
        userRepo.Seed(manager);

        var (_, _, rawToken) = await guestSvc.InviteGuestAsync(manager, 1, "expired.guest@partner.org", 60, 5, "654321");
        var (guestUser, _, _) = guestSvc.AcceptInvitation(rawToken, "Guest One", "GuestPass@2026!");
        Assert.Equal((int)UserRole.Guest, guestUser.RoleId);
        Assert.NotNull(guestUser.ExpiryDate);

        // Expire the guest account and verify login is blocked
        guestUser.ExpiryDate = DateTime.UtcNow.AddMinutes(-5);
        await Assert.ThrowsAsync<FortressException>(() =>
            authSvc.InitiateLoginAsync("expired.guest@partner.org", "GuestPass@2026!", "Browser", "127.0.0.1"));
    }

    // ---- Test Fakes ----
    private sealed class InMemUserRepo : IUserRepository
    {
        private readonly List<User> _users = new();
        private readonly Dictionary<int, IReadOnlyList<string>> _customPerms = new();
        private int _nextId = 1;

        public void Seed(User u, IReadOnlyList<string>? overridePerms = null)
        {
            if (u.UserId == 0) u.UserId = _nextId++; else _nextId = Math.Max(_nextId, u.UserId + 1);
            _users.Add(u);
            if (overridePerms != null) _customPerms[u.UserId] = overridePerms;
        }
        public User? GetById(int userId) => _users.FirstOrDefault(u => u.UserId == userId);
        public User? GetByEmail(string email) => _users.FirstOrDefault(u => u.EmailNormalized == email.Trim().ToUpperInvariant());
        public User? GetBySystemId(string systemId) => _users.FirstOrDefault(u => !string.IsNullOrEmpty(u.SystemId) && string.Equals(u.SystemId, systemId.Trim().ToUpperInvariant(), StringComparison.OrdinalIgnoreCase));
        public User? GetSystemSuperUser() => _users.FirstOrDefault(u => u.IsSystemAccount);
        public int Insert(User user) { user.UserId = _nextId++; _users.Add(user); return user.UserId; }
        public void Update(User user) { }
        public void UpdatePassword(int userId, byte[] passwordHash, byte[] salt) { var u = GetById(userId); if (u != null) { u.PasswordHash = passwordHash; u.Salt = salt; } }
        public void UpdateMustChangePassword(int userId, bool mustChangePassword) { var u = GetById(userId); if (u != null) u.MustChangePassword = mustChangePassword; }
        public void ApproveUser(int userId, int roleId, int approvedBy)
        {
            var u = GetById(userId);
            if (u != null) { u.RoleId = roleId; u.Status = AccountStatus.ApprovedPendingPassword; u.ApprovedBy = approvedBy; u.ApprovedAt = DateTime.UtcNow; u.RejectedReason = null; }
        }
        public void RejectUser(int userId, string? reason)
        {
            var u = GetById(userId);
            if (u != null) { u.Status = AccountStatus.Rejected; u.RejectedReason = reason; }
        }
        public void UpdateStatus(int userId, string status) { var u = GetById(userId); if (u != null) u.Status = Enum.Parse<AccountStatus>(status, true); }
        public void LockUser(int userId, string? reason) { var u = GetById(userId); if (u != null) u.Status = AccountStatus.Locked; }
        public void UpdateFailedLoginState(int userId, byte failedAttempts, DateTime? lockoutExpiresAt) { }
        public void UpdateLastLogin(int userId) { }
        public void UpdateThreatScore(int userId, int threatScore) { var u = GetById(userId); if (u != null) u.ThreatScore = threatScore; }
        public void RecordLoginAttempt(int? userId, string email, bool success, string? deviceName, string? ipAddress) { }
        public IReadOnlyList<User> GetAll() => _users;
        public IReadOnlyList<string> GetUserPermissions(int userId)
        {
            if (_customPerms.TryGetValue(userId, out var p)) return p;
            var u = GetById(userId);
            return u?.RoleId switch
            {
                (int)UserRole.SuperUser => new[] { "USER_MANAGE", "USER_LOCK", "USER_UNLOCK", "ROLE_CHANGE", "AUDIT_VIEW", "AUDIT_VERIFY", "THREAT_VIEW" },
                (int)UserRole.SecurityAdmin => new[] { "USER_LOCK", "USER_UNLOCK", "THREAT_VIEW", "AUDIT_VIEW" },
                (int)UserRole.VaultManager => new[] { "VAULT_CREATE", "VAULT_UPDATE", "FILE_VIEW", "FILE_UPLOAD", "FILE_DOWNLOAD", "FILE_SHARE" },
                (int)UserRole.Member => new[] { "FILE_VIEW", "FILE_UPLOAD", "FILE_DOWNLOAD", "FILE_SHARE" },
                (int)UserRole.Guest => new[] { "FILE_VIEW" },
                (int)UserRole.Auditor => new[] { "AUDIT_VIEW", "AUDIT_VERIFY", "THREAT_VIEW" },
                _ => Array.Empty<string>()
            };
        }
    }

    private sealed class InMemRoleRepo : IRoleRepository
    {
        private readonly List<Role> _roles = new()
        {
            new() { RoleId = 1, RoleName = "Super User" },
            new() { RoleId = 2, RoleName = "Security Admin" },
            new() { RoleId = 3, RoleName = "Vault Manager" },
            new() { RoleId = 4, RoleName = "Member" },
            new() { RoleId = 5, RoleName = "Guest" },
            new() { RoleId = 6, RoleName = "Auditor" }
        };
        public IReadOnlyList<Role> GetAllRoles() => _roles;
        public IReadOnlyList<Permission> GetAllPermissions() => Array.Empty<Permission>();
        public Dictionary<int, IReadOnlyList<string>> GetRolePermissionsMap() => new();
    }

    private sealed class MemOtpService : IOtpService
    {
        private readonly Dictionary<(int, OtpPurpose), string> _codes = new();
        public string LastCodeFor(int userId, OtpPurpose purpose) => _codes.TryGetValue((userId, purpose), out var c) ? c : "654321";
        public Task<string> GenerateAndSendOtpAsync(IUserPrincipal user, OtpPurpose purpose, string? destinationEmail = null)
        {
            string code = ((100000 + user.UserId * 7 + (int)purpose) % 900000 + 100000).ToString();
            _codes[(user.UserId, purpose)] = code;
            return Task.FromResult(code);
        }
        public bool VerifyOtp(int userId, OtpPurpose purpose, string rawOtpCode) =>
            _codes.TryGetValue((userId, purpose), out var expected) && expected == rawOtpCode;
        public bool CanResendOtp(int userId, OtpPurpose purpose) => true;
    }

    private sealed class AlwaysOkOtp : IOtpService
    {
        public Task<string> GenerateAndSendOtpAsync(IUserPrincipal user, OtpPurpose purpose, string? destinationEmail = null) => Task.FromResult("654321");
        public bool VerifyOtp(int userId, OtpPurpose purpose, string rawOtpCode) => true;
        public bool CanResendOtp(int userId, OtpPurpose purpose) => true;
    }

    private sealed class InMemAuditRepo : IAuditRepository
    {
        private readonly List<AuditEntry> _entries = new();
        public long InsertAuditLog(AuditEntry entry) { entry.LogId = _entries.Count + 1; _entries.Add(entry); return entry.LogId; }
        public AuditEntry? GetLatestEntry() => _entries.LastOrDefault();
        public IReadOnlyList<AuditEntry> GetAllChronological() => _entries;
        public IReadOnlyList<AuditEntry> GetRecent(int count) => _entries.TakeLast(count).Reverse().ToList();
    }

    private sealed class InMemSessRepo : IUserSessionRepository
    {
        private readonly List<UserSession> _sessions = new();
        public Guid CreateSession(UserSession session) { _sessions.Add(session); return session.SessionId; }
        public UserSession? GetByTokenHash(byte[] tokenHash) => _sessions.FirstOrDefault(s => s.SessionTokenHash.SequenceEqual(tokenHash));
        public IReadOnlyList<UserSession> GetByUserId(int userId) => _sessions.Where(s => s.UserId == userId).ToList();
        public void TouchLastActivity(Guid sessionId) { }
        public void GrantTopSecretAccess(Guid sessionId, int vaultId, DateTime expiresAt) { }
        public void RevokeSession(Guid sessionId) { var s = _sessions.FirstOrDefault(x => x.SessionId == sessionId); if (s != null) s.IsRevoked = true; }
        public void RevokeAllForUser(int userId) { foreach (var s in _sessions.Where(x => x.UserId == userId)) s.IsRevoked = true; }
    }

    private sealed class InMemRevoker : IUserSessionRevoker
    {
        private readonly IUserSessionRepository _repo;
        public InMemRevoker(IUserSessionRepository repo) => _repo = repo;
        public void RevokeAllForUser(int userId) => _repo.RevokeAllForUser(userId);
    }

    private sealed class InMemThreatRepo : IThreatRepository
    {
        public void InsertEvent(ThreatEvent threatEvent) { }
        public ThreatRule? GetRule(string eventType) => new() { EventType = eventType, Points = 5, IsEnabled = true };
        public IReadOnlyList<ThreatRule> GetAllRules() => Array.Empty<ThreatRule>();
        public IReadOnlyList<ThreatEvent> GetRecentAllEvents(int count = 100) => Array.Empty<ThreatEvent>();
        public IReadOnlyList<ThreatEvent> GetRecentEvents(int userId, TimeSpan window) => Array.Empty<ThreatEvent>();
        public int GetUserRecentEventCount(int userId, string eventType, TimeSpan window) => 0;
        public void UpdateRule(string eventType, int points, bool isEnabled) { }
    }

    private sealed class EmptyVaultRepo : IVaultRepository
    {
        public Vault? GetById(int vaultId) => null;
        public IReadOnlyList<Vault> GetAllVaults() => Array.Empty<Vault>();
        public IReadOnlyList<Vault> GetVaultsByOwner(int ownerId) => Array.Empty<Vault>();
        public IReadOnlyList<Vault> GetAccessibleVaults(int userId) => Array.Empty<Vault>();
        public int CreateVault(Vault vault) => 0;
        public void UpdateVault(Vault vault) { }
        public VaultAccess? GetAccess(int vaultId, int userId) => null;
        public IReadOnlyList<VaultAccess> GetAccessList(int vaultId) => Array.Empty<VaultAccess>();
        public void SetAccess(VaultAccess access) { }
        public void RemoveAccess(int vaultId, int userId) { }
    }

    private sealed class SingleVaultRepo : IVaultRepository
    {
        private readonly Vault _v = new() { VaultId = 1, Name = "Partner Vault", Classification = VaultClassification.Normal, OwnerId = 3, IsActive = true };
        private readonly List<VaultAccess> _acls = new();
        public Vault? GetById(int vaultId) => vaultId == 1 ? _v : null;
        public IReadOnlyList<Vault> GetAllVaults() => new[] { _v };
        public IReadOnlyList<Vault> GetVaultsByOwner(int ownerId) => new[] { _v };
        public IReadOnlyList<Vault> GetAccessibleVaults(int userId) => new[] { _v };
        public int CreateVault(Vault vault) => 1;
        public void UpdateVault(Vault vault) { }
        public VaultAccess? GetAccess(int vaultId, int userId) => _acls.FirstOrDefault(a => a.VaultId == vaultId && a.UserId == userId);
        public IReadOnlyList<VaultAccess> GetAccessList(int vaultId) => _acls;
        public void SetAccess(VaultAccess access) { _acls.RemoveAll(a => a.VaultId == access.VaultId && a.UserId == access.UserId); _acls.Add(access); }
        public void RemoveAccess(int vaultId, int userId) => _acls.RemoveAll(a => a.VaultId == vaultId && a.UserId == userId);
    }

    private sealed class SingleFileRepo : IFileRepository
    {
        private readonly VaultFile _f = new() { FileId = 1, VaultId = 1, FileName = "nda.pdf", Status = FileStatus.Active };
        public VaultFile? GetById(int fileId) => fileId == 1 ? _f : null;
        public IReadOnlyList<VaultFile> GetFilesByVault(int vaultId) => new[] { _f };
        public int InsertFile(VaultFile file) => 1;
        public void UpdateFileName(int fileId, string newFileName) { }
        public void UpdateFileStatus(int fileId, string status) { }
        public void UpdateFileAfterNewVersion(int fileId, string storedFileName, string storedPath, long sizeBytes, byte[] fileHash) { }
        public void InsertVersion(FileVersion version) { }
        public IReadOnlyList<FileVersion> GetVersions(int fileId) => Array.Empty<FileVersion>();
    }

    private sealed class EmptyShareRepo : IShareRepository
    {
        public int CreateShareLink(ShareLink link) => 0;
        public ShareLink? GetById(int linkId) => null;
        public ShareLink? GetByTokenHash(byte[] tokenHash) => null;
        public bool IncrementViewsUsed(int linkId) => false;
        public void RevokeLink(int linkId) { }
        public IReadOnlyList<ShareLink> GetActiveLinks() => Array.Empty<ShareLink>();
        public IReadOnlyList<ShareLink> GetAllLinks() => Array.Empty<ShareLink>();
    }

    private sealed class MemShareRepo : IShareRepository
    {
        private readonly List<ShareLink> _links = new();
        public int CreateShareLink(ShareLink link) { link.LinkId = _links.Count + 1; _links.Add(link); return link.LinkId; }
        public ShareLink? GetById(int linkId) => _links.FirstOrDefault(l => l.LinkId == linkId);
        public ShareLink? GetByTokenHash(byte[] tokenHash) => _links.FirstOrDefault(l => l.TokenHash.SequenceEqual(tokenHash));
        public bool IncrementViewsUsed(int linkId) { var l = GetById(linkId); if (l == null) return false; l.ViewsUsed++; return true; }
        public void RevokeLink(int linkId) { }
        public IReadOnlyList<ShareLink> GetActiveLinks() => _links;
        public IReadOnlyList<ShareLink> GetAllLinks() => _links;
    }

    private sealed class MemInvRepo : IGuestInvitationRepository
    {
        private readonly List<GuestInvitation> _list = new();
        public int Insert(GuestInvitation inv) { inv.InvitationId = _list.Count + 1; _list.Add(inv); return inv.InvitationId; }
        public GuestInvitation? GetById(int id) => _list.FirstOrDefault(i => i.InvitationId == id);
        public GuestInvitation? GetPendingByLinkId(int linkId) => _list.FirstOrDefault(i => i.LinkId == linkId && i.Status == "Pending");
        public IReadOnlyList<GuestInvitation> GetAll() => _list;
        public void MarkAccepted(int id, int guestUserId) { var i = GetById(id); if (i != null) { i.Status = "Accepted"; i.GuestUserId = guestUserId; i.AcceptedAt = DateTime.UtcNow; } }
        public void Revoke(int id) { var i = GetById(id); if (i != null) i.Status = "Revoked"; }
    }

    private sealed class InMemNotifRepo : INotificationRepository
    {
        private readonly List<EmailNotification> _items = new();
        public int Insert(EmailNotification n) { n.NotificationId = _items.Count + 1; _items.Add(n); return n.NotificationId; }
        public void UpdateStatus(int notificationId, string status, DateTime? sentAt = null, string? errorMessage = null) { }
        public IReadOnlyList<EmailNotification> GetAllRecent(int count = 100) => _items;
        public IReadOnlyList<EmailNotification> GetByUserId(int userId, int count = 100) => _items;
    }

    private sealed class NoOpEmail : IEmailSender
    {
        public Task SendEmailAsync(string toEmail, string subject, string body, bool isHtml = false) => Task.CompletedTask;
        public Task SendOtpEmailAsync(string toEmail, string fullName, string otpCode, string purpose) => Task.CompletedTask;
        public Task SendSecurityAlertAsync(string toEmail, string adminName, string targetUserEmail, string alertReason, int threatScore) => Task.CompletedTask;
    }
}
