using System.Data;
using Fortress.Api.Controllers;
using Fortress.Api.DTOs;
using Fortress.Api.Middleware;
using Fortress.Core.Interfaces;
using Fortress.Core.Models.Domain;
using Fortress.Data.Repositories;
using Fortress.Modules.Module01_UserRoleManagement;
using Fortress.Modules.Module02_Authentication;
using Fortress.Modules.Module03_OTPVerification;
using Fortress.Modules.Module05_AccessControl;
using Fortress.Modules.Module06_VaultManagement;
using Fortress.Modules.Module07_FileManagement;
using Fortress.Services.Audit;
using Fortress.Services.Authentication;
using Fortress.Services.Threat;
using Fortress.Shared.Contracts;
using Fortress.Shared.Database;
using Fortress.Shared.Enums;
using Fortress.Shared.Exceptions;
using Fortress.Shared.Models;
using Fortress.Shared.Utilities;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.SqlClient;
using Xunit;

namespace Fortress.Tests;

public class UserSetupAndSuperUserReplacementTests
{
    private const string LocalDbConnection =
        "Server=.\\SQLEXPRESS;Database=FortressDB;Trusted_Connection=True;TrustServerCertificate=True;Encrypt=False;";

    [Fact]
    public async Task SignUp_HttpOnlyCookie_Approval_SingleUseSetupToken_CrossDeviceRecovery_AndAllRolesRouting()
    {
        var userRepo = new InMemUserRepo();
        var roleRepo = new InMemRoleRepo();
        var audit = new AuditLogger(new InMemAuditRepo());
        var threat = new ThreatEngine(new InMemThreatRepo(), userRepo, new NoOpEmail(), audit);
        var guard = new AccessGuard(userRepo, new EmptyVaultRepo(), audit, threat);
        var otpSvc = new MemOtpService();
        var sessRepo = new InMemSessRepo();
        var userSvc = new UserService(userRepo, roleRepo, guard, otpSvc, new InMemRevoker(sessRepo), audit);
        var authSvc = new AuthenticationService(userRepo, otpSvc, threat, audit, sessRepo);

        var superUser = authSvc.BootstrapSuperUser("Root Admin", "SYS-ADMIN-001", "RootPass@2026!");

        var rolesToVerify = new[]
        {
            (RoleId: (int)UserRole.SecurityAdmin, ExpectedRoute: "pages/dashboards/security-admin-dashboard.html", Email: "secadmin.new@org.local"),
            (RoleId: (int)UserRole.VaultManager,  ExpectedRoute: "pages/dashboards/vault-manager-dashboard.html",  Email: "vm.new@org.local"),
            (RoleId: (int)UserRole.Member,        ExpectedRoute: "pages/dashboards/member-dashboard.html",         Email: "member.new@org.local"),
            (RoleId: (int)UserRole.Guest,         ExpectedRoute: "pages/dashboards/guest-dashboard.html",          Email: "guest.new@org.local"),
            (RoleId: (int)UserRole.Auditor,       ExpectedRoute: "pages/dashboards/auditor-dashboard.html",        Email: "auditor.new@org.local")
        };

        foreach (var entry in rolesToVerify)
        {
            // 1. Register via AuthController without upfront password -> zero-byte sentinel
            var httpCtx = new DefaultHttpContext();
            var ctrl = new AuthController(authSvc, userRepo, otpSvc, sessRepo, audit)
            {
                ControllerContext = new ControllerContext { HttpContext = httpCtx }
            };

            var regResult = Assert.IsType<ObjectResult>(await ctrl.Register(new RegisterRequest($"User {entry.RoleId}", entry.Email)));
            Assert.Equal(StatusCodes.Status201Created, regResult.StatusCode);

            var pendingUser = userRepo.GetByEmail(entry.Email)!;
            Assert.Equal(AccountStatus.PendingVerification, pendingUser.Status);
            Assert.Empty(pendingUser.PasswordHash);
            Assert.Empty(pendingUser.Salt);

            // Sentinel credentials never authenticate
            Assert.False(CryptoHelper.VerifyPassword("anything", pendingUser.PasswordHash, pendingUser.Salt));
            await Assert.ThrowsAsync<FortressException>(() => authSvc.InitiateLoginAsync(entry.Email, "SomePass@2026!"));
            Assert.Throws<FortressException>(() => OtpVerificationRules.EnsureUserEligibleForOtp(pendingUser, OtpPurpose.LOGIN));

            // 2. Verify REGISTER OTP via AuthController -> sets HttpOnly; SameSite=Strict; Path=/api/auth cookie
            string regOtp = otpSvc.LastCodeFor(pendingUser.UserId, OtpPurpose.REGISTER);
            Assert.IsType<OkObjectResult>(ctrl.VerifyOtp(new VerifyOtpRequest(pendingUser.UserId, null, regOtp, "REGISTER", null, null)));
            string setCookieHeader = httpCtx.Response.Headers["Set-Cookie"].ToString();
            Assert.Contains("fortress_setup_token=", setCookieHeader);
            Assert.Contains("httponly", setCookieHeader, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("samesite=strict", setCookieHeader, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("path=/api/auth", setCookieHeader, StringComparison.OrdinalIgnoreCase);

            // Extract raw setup cookie value as browser would send on subsequent same-origin /api/auth calls
            string rawCookieToken = ExtractCookieValue(setCookieHeader, "fortress_setup_token");
            Assert.NotEmpty(rawCookieToken);

            // 3. Super User approves & assigns role -> ApprovedPendingPassword (no unsolicited OTP generated!)
            int otpCountBeforeApproval = otpSvc.SendCount;
            var approvedResp = userSvc.ApproveRegistration(superUser, pendingUser.UserId, entry.RoleId);
            Assert.Equal(AccountStatus.ApprovedPendingPassword.ToString(), approvedResp.Status);
            Assert.Equal(entry.RoleId, approvedResp.RoleId);
            Assert.Equal(otpCountBeforeApproval, otpSvc.SendCount);

            // ApprovedPendingPassword user cannot log in or trigger normal LOGIN/RESET OTP
            await Assert.ThrowsAsync<AccessDeniedException>(() => authSvc.InitiateLoginAsync(entry.Email, "Pass@2026!"));
            Assert.Throws<AccessDeniedException>(() => OtpVerificationRules.EnsureUserEligibleForOtp(userRepo.GetById(pendingUser.UserId)!, OtpPurpose.LOGIN));

            // 4. Complete registration with the setup cookie -> sets permanent password & routes by assigned DB RoleId
            var completeCtx = new DefaultHttpContext();
            completeCtx.Request.Headers.Cookie = $"fortress_setup_token={rawCookieToken}";
            var completeCtrl = new AuthController(authSvc, userRepo, otpSvc, sessRepo, audit)
            {
                ControllerContext = new ControllerContext { HttpContext = completeCtx }
            };
            Assert.IsType<OkObjectResult>(completeCtrl.CompleteRegistration(new CompleteRegistrationDto(entry.Email, "Permanent@2026!", "Edge")));

            var activated = userRepo.GetByEmail(entry.Email)!;
            Assert.Equal(AccountStatus.Active, activated.Status);
            Assert.Equal(entry.RoleId, activated.RoleId);
            Assert.Equal(64, activated.PasswordHash.Length);
            Assert.Equal(32, activated.Salt.Length);
            Assert.Null(activated.SetupTokenHash);
            Assert.Equal(entry.ExpectedRoute, AuthenticationWorkflow.GetDashboardRouteForRole(activated.RoleId));

            // Replay / concurrent second submission using the same token fails
            Assert.Throws<FortressException>(() =>
                authSvc.CompleteApprovedRegistration(entry.Email, rawCookieToken, "AnotherPass@2026!"));
        }

        // 5. Expired 7-day setup token & cross-device on-demand recovery OTP flow
        var delayed = await authSvc.RegisterAsync("Delayed Approvee", "delayed@org.local");
        var (_, expiredToken, _, _) = authSvc.VerifyRegistrationOtpWithSetupToken(delayed.UserId, otpSvc.LastCodeFor(delayed.UserId, OtpPurpose.REGISTER));
        userSvc.ApproveRegistration(superUser, delayed.UserId, (int)UserRole.VaultManager);

        // Simulate 8 days passing before user returns
        var delayedRow = userRepo.GetById(delayed.UserId)!;
        delayedRow.SetupTokenExpiresAt = DateTime.UtcNow.AddDays(-1);
        Assert.Throws<AccessDeniedException>(() =>
            authSvc.CompleteApprovedRegistration("delayed@org.local", expiredToken, "NewPass@2026!"));

        // On-demand recovery works ONLY for ApprovedPendingPassword (never PendingApproval!)
        var stillPending = await authSvc.RegisterAsync("Still Waiting", "waiting@org.local");
        authSvc.VerifyRegistrationOtp(stillPending.UserId, otpSvc.LastCodeFor(stillPending.UserId, OtpPurpose.REGISTER));
        int countBefore = otpSvc.SendCount;
        await authSvc.RequestApprovedSetupRecoveryOtpAsync("waiting@org.local");
        Assert.Equal(countBefore, otpSvc.SendCount); // PendingApproval receives zero recovery OTP!

        // Delayed ApprovedPendingPassword user requests & verifies on-demand OTP -> receives fresh 15-min token -> sets password -> Vault Manager!
        await authSvc.RequestApprovedSetupRecoveryOtpAsync("delayed@org.local");
        string recOtp = otpSvc.LastCodeFor(delayed.UserId, OtpPurpose.REGISTER);
        var (_, recoveredToken, recExp) = authSvc.VerifyApprovedSetupRecoveryOtp("delayed@org.local", recOtp);
        Assert.True(recExp > DateTime.UtcNow && recExp <= DateTime.UtcNow.AddMinutes(16));

        var (finalDelayed, _, _) = authSvc.CompleteApprovedRegistration("delayed@org.local", recoveredToken, "VaultReady@2026!");
        Assert.Equal((int)UserRole.VaultManager, finalDelayed.RoleId);
        Assert.Equal(AccountStatus.Active, finalDelayed.Status);
    }

    [Fact]
    public async Task CreateUser_EnforcesTempPasswordRotation_AndExpiredTempPasswordRevokesSession()
    {
        var userRepo = new InMemUserRepo();
        var roleRepo = new InMemRoleRepo();
        var audit = new AuditLogger(new InMemAuditRepo());
        var threat = new ThreatEngine(new InMemThreatRepo(), userRepo, new NoOpEmail(), audit);
        var guard = new AccessGuard(userRepo, new EmptyVaultRepo(), audit, threat);
        var otpSvc = new MemOtpService();
        var sessRepo = new InMemSessRepo();
        var userSvc = new UserService(userRepo, roleRepo, guard, otpSvc, new InMemRevoker(sessRepo), audit);
        var authSvc = new AuthenticationService(userRepo, otpSvc, threat, audit, sessRepo);

        var superUser = authSvc.BootstrapSuperUser("Root Admin", "SYS-ADMIN-001", "RootPass@2026!");

        var created = userSvc.CreateUser(superUser, new CreateUserRequest("Maya Manager", "maya@org.local", "TempMgr@2026!", (int)UserRole.VaultManager, null));
        Assert.True(created.MustChangePassword);
        var userEntity = userRepo.GetById(created.UserId)!;
        Assert.NotNull(userEntity.TempPasswordExpiresAt);

        // User signs in with temp password + LOGIN OTP
        await authSvc.InitiateLoginAsync("maya@org.local", "TempMgr@2026!", "Edge");
        var (logged, rawTok, sess) = authSvc.CompleteLoginSession(userEntity.UserId, otpSvc.LastCodeFor(userEntity.UserId, OtpPurpose.LOGIN), "Edge");
        Assert.True(logged.MustChangePassword);

        // Protected endpoint blocked with 403 MUST_CHANGE_PASSWORD before rotation
        var mw = new SessionAuthMiddleware(_ => Task.CompletedTask);
        var blocked = new DefaultHttpContext();
        blocked.Request.Path = "/api/vaults";
        blocked.Request.Headers.Authorization = $"Bearer {rawTok}";
        blocked.Response.Body = new MemoryStream();
        await mw.InvokeAsync(blocked, sessRepo, userRepo);
        Assert.Equal(StatusCodes.Status403Forbidden, blocked.Response.StatusCode);

        // ChangeRequiredPassword works for non-Super-User and routes to Vault Manager dashboard
        var updated = authSvc.ChangeRequiredPassword(logged, "TempMgr@2026!", "MayaFinal@2026!");
        Assert.False(updated.MustChangePassword);
        Assert.Equal("pages/dashboards/vault-manager-dashboard.html", AuthenticationWorkflow.GetDashboardRouteForRole(updated.RoleId));

        // Now test expired temp password invalidating an open session via SessionAuthMiddleware
        var expResp = userSvc.CreateUser(superUser, new CreateUserRequest("Exp User", "exp@org.local", "TempExp@2026!", (int)UserRole.Member, null));
        await authSvc.InitiateLoginAsync("exp@org.local", "TempExp@2026!", "Edge");
        var (expUser, expTok, expSess) = authSvc.CompleteLoginSession(expResp.UserId, otpSvc.LastCodeFor(expResp.UserId, OtpPurpose.LOGIN), "Edge");
        expUser.TempPasswordExpiresAt = DateTime.UtcNow.AddMinutes(-1);

        var expiredCtx = new DefaultHttpContext();
        expiredCtx.Request.Path = "/api/auth/change-required-password";
        expiredCtx.Request.Headers.Authorization = $"Bearer {expTok}";
        expiredCtx.Response.Body = new MemoryStream();
        await mw.InvokeAsync(expiredCtx, sessRepo, userRepo);
        Assert.Equal(StatusCodes.Status401Unauthorized, expiredCtx.Response.StatusCode);
        Assert.True(sessRepo.GetByUserId(expUser.UserId).All(s => s.IsRevoked));
    }

    [Fact]
    public async Task ReplaceSuperUser_InMemory_SupportsPromotionAndNewAccount_RevokesOldSessions_AndDeniesOtherRoles()
    {
        var userRepo = new InMemUserRepo();
        var roleRepo = new InMemRoleRepo();
        var audit = new AuditLogger(new InMemAuditRepo());
        var threat = new ThreatEngine(new InMemThreatRepo(), userRepo, new NoOpEmail(), audit);
        var guard = new AccessGuard(userRepo, new EmptyVaultRepo(), audit, threat);
        var otpSvc = new MemOtpService();
        var sessRepo = new InMemSessRepo();
        var userSvc = new UserService(userRepo, roleRepo, guard, otpSvc, new InMemRevoker(sessRepo), audit);
        var authSvc = new AuthenticationService(userRepo, otpSvc, threat, audit, sessRepo);

        var su1 = authSvc.BootstrapSuperUser("CEO One", "SYS-CEO-001", "CeoOne@2026!", "ceo1@org.local");
        var (_, su1Tok, su1Sess) = authSvc.LoginSuperUserBySystemId("SYS-CEO-001", "CeoOne@2026!");
        byte[] su1TokHash = CryptoHelper.ComputeSha256(su1Tok);

        var member = new Member { FullName = "Promoted Exec", Email = "exec@org.local", EmailNormalized = "EXEC@ORG.LOCAL", RoleId = (int)UserRole.Member, Status = AccountStatus.Active };
        userRepo.Seed(member);
        var (_, memTok, _) = authSvc.LoginSuperUserBySystemId_OrSeedMemberSession(sessRepo, member);

        // Non-Super-User cannot invoke ReplaceSuperUser
        Assert.Throws<AccessDeniedException>(() => userSvc.ReplaceSuperUser(
            member, new ReplaceSuperUserRequest(null, "X", "x@org.local", "SYS-HACK-001", "HackPass@2026!"), CryptoHelper.ComputeSha256(memTok)));

        // Promote existing active Member -> preserves UserId & Email, assigns SystemId, revokes old CEO & old member sessions
        var resp1 = userSvc.ReplaceSuperUser(
            su1,
            new ReplaceSuperUserRequest(member.UserId, null, null, "SYS-CEO-002", "CeoTwo@2026!", DisablePreviousAccount: true),
            su1TokHash);

        Assert.Equal(member.UserId, resp1.NewSuperUserId);
        Assert.Equal(AccountStatus.Disabled, userRepo.GetById(su1.UserId)!.Status);
        Assert.False(userRepo.GetById(su1.UserId)!.IsSystemAccount);
        Assert.Null(userRepo.GetById(su1.UserId)!.SystemId);
        Assert.True(sessRepo.GetByUserId(su1.UserId).All(s => s.IsRevoked));
        Assert.True(sessRepo.GetByUserId(member.UserId).All(s => s.IsRevoked));
        Assert.False(su1Sess.IsActive());

        // Old CEO cannot log in via SystemId anymore
        Assert.Throws<FortressException>(() => authSvc.LoginSuperUserBySystemId("SYS-CEO-001", "CeoOne@2026!"));

        // New CEO logs in cleanly with SYS-CEO-002 + new password, then replaces with brand-new individual account
        var (su2, su2Tok, _) = authSvc.LoginSuperUserBySystemId("SYS-CEO-002", "CeoTwo@2026!");
        var resp2 = userSvc.ReplaceSuperUser(
            su2,
            new ReplaceSuperUserRequest(null, "CEO Three", "ceo3@org.local", "SYS-CEO-003", "CeoThree@2026!", DisablePreviousAccount: true),
            CryptoHelper.ComputeSha256(su2Tok));

        Assert.Equal("SYS-CEO-003", resp2.NewSystemId);
        Assert.Single(userRepo.GetAll(), u => u.IsSystemAccount && u.RoleId == (int)UserRole.SuperUser && u.Status == AccountStatus.Active);
        Assert.True(audit.VerifyChain().IsValid);
    }

    [Fact]
    public void LiveDatabase_SqlSecurity_FortressAppUser_Trigger_StoredProcedure_AndAuditChain()
    {
        using var conn = new SqlConnection(LocalDbConnection);
        conn.Open();

        int activeSuperId;
        using (var getSuCmd = new SqlCommand(
            "SELECT TOP 1 UserId FROM dbo.Users WHERE IsSystemAccount = 1 AND Status = 'Active' ORDER BY UserId DESC;",
            conn))
        {
            object? suObj = getSuCmd.ExecuteScalar();
            Assert.NotNull(suObj);
            activeSuperId = Convert.ToInt32(suObj);
        }

        // 1. Ordinary FortressAppUser DB principal MUST fail to execute sp_ReplaceSuperUser (Msg 229)
        using (var appCmd = new SqlCommand(@"
            EXECUTE AS USER = 'FortressAppUser';
            BEGIN TRY
                DECLARE @OutId INT;
                EXEC dbo.sp_ReplaceSuperUser
                    @OutgoingUserId = @ActiveSuId,
                    @CallerSessionTokenHash = 0x00,
                    @IncomingExistingUserId = NULL,
                    @IncomingFullName = N'Evil',
                    @IncomingEmail = N'evil@local.test',
                    @NewSystemId = N'SYS-EVIL-001',
                    @NewPasswordHash = 0x01,
                    @NewSalt = 0x01,
                    @OutgoingStatus = N'Disabled',
                    @MustChangePassword = 0,
                    @NewSuperUserId = @OutId OUTPUT;
            END TRY
            BEGIN CATCH
                REVERT;
                THROW;
            END CATCH
            REVERT;", conn))
        {
            appCmd.Parameters.Add(new SqlParameter("@ActiveSuId", SqlDbType.Int) { Value = activeSuperId });
            var ex = Assert.Throws<SqlException>(() => appCmd.ExecuteNonQuery());
            Assert.Equal(229, ex.Number);
        }

        // 2. FortressAppUser MUST also fail to update IsSystemAccount directly (Msg 230 / 229)
        using (var colCmd = new SqlCommand(@"
            EXECUTE AS USER = 'FortressAppUser';
            BEGIN TRY
                UPDATE dbo.Users SET IsSystemAccount = 0 WHERE UserId = @ActiveSuId;
            END TRY
            BEGIN CATCH
                REVERT;
                THROW;
            END CATCH
            REVERT;", conn))
        {
            colCmd.Parameters.Add(new SqlParameter("@ActiveSuId", SqlDbType.Int) { Value = activeSuperId });
            var ex = Assert.Throws<SqlException>(() => colCmd.ExecuteNonQuery());
            Assert.True(ex.Number is 229 or 230, $"Expected permission denied error 229/230, got {ex.Number}: {ex.Message}");
        }

        // 3. FortressSuccessionOperator WITHOUT valid active Super User SessionTokenHash MUST fail (51011)
        using (var noSessCmd = new SqlCommand(@"
            EXECUTE AS USER = 'FortressSuccessionOperator';
            BEGIN TRY
                DECLARE @OutId INT;
                DECLARE @FakeHash VARBINARY(32) = HASHBYTES('SHA2_256', N'invalid-session');
                DECLARE @H VARBINARY(64) = CAST(REPLICATE(0xAA, 64) AS VARBINARY(64));
                DECLARE @S VARBINARY(32) = CAST(REPLICATE(0xBB, 32) AS VARBINARY(32));
                EXEC dbo.sp_ReplaceSuperUser
                    @OutgoingUserId = @ActiveSuId,
                    @CallerSessionTokenHash = @FakeHash,
                    @IncomingExistingUserId = NULL,
                    @IncomingFullName = N'Fake',
                    @IncomingEmail = N'fake@local.test',
                    @NewSystemId = N'SYS-FAKE-001',
                    @NewPasswordHash = @H,
                    @NewSalt = @S,
                    @OutgoingStatus = N'Disabled',
                    @MustChangePassword = 0,
                    @NewSuperUserId = @OutId OUTPUT;
            END TRY
            BEGIN CATCH
                REVERT;
                THROW;
            END CATCH
            REVERT;", conn))
        {
            noSessCmd.Parameters.Add(new SqlParameter("@ActiveSuId", SqlDbType.Int) { Value = activeSuperId });
            var ex = Assert.Throws<SqlException>(() => noSessCmd.ExecuteNonQuery());
            Assert.Equal(51011, ex.Number);
        }

        // 4. Direct top-level UPDATE as dbo bypassing sp_ReplaceSuperUser MUST hit TR_ProtectSuperUser (50001)
        using (var trigTx = conn.BeginTransaction())
        {
            using var trigCmd = new SqlCommand("UPDATE dbo.Users SET RoleId = 4 WHERE UserId = @ActiveSuId;", conn, trigTx);
            trigCmd.Parameters.Add(new SqlParameter("@ActiveSuId", SqlDbType.Int) { Value = activeSuperId });
            var ex = Assert.Throws<SqlException>(() => trigCmd.ExecuteNonQuery());
            Assert.Equal(50001, ex.Number);
            trigTx.Rollback();
        }

        // 5. Full atomic succession + AuditLogger hash-chain insert inside ONE rolled-back Serializable SQL transaction
        using var tx = conn.BeginTransaction(IsolationLevel.Serializable);
        try
        {
            string rawTok = CryptoHelper.GenerateSharingToken();
            byte[] tokHash = CryptoHelper.ComputeSha256(rawTok);
            Guid sessId = Guid.NewGuid();

            using (var insSess = new SqlCommand(@"
                INSERT INTO dbo.UserSessions (SessionId, UserId, SessionTokenHash, DeviceName, CreatedAt, ExpiresAt, IsRevoked)
                VALUES (@Sid, @ActiveSuId, @Hash, N'SqlSecurityTest', SYSUTCDATETIME(), DATEADD(HOUR, 1, SYSUTCDATETIME()), 0);", conn, tx))
            {
                insSess.Parameters.Add(new SqlParameter("@Sid", SqlDbType.UniqueIdentifier) { Value = sessId });
                insSess.Parameters.Add(new SqlParameter("@ActiveSuId", SqlDbType.Int) { Value = activeSuperId });
                insSess.Parameters.Add(new SqlParameter("@Hash", SqlDbType.VarBinary, 32) { Value = tokHash });
                insSess.ExecuteNonQuery();
            }

            byte[] newSalt = CryptoHelper.GenerateSalt(32);
            byte[] newHash = CryptoHelper.HashPassword("TestNewCeo@2026!", newSalt);
            int newSuperId;

            using (var execSp = new SqlCommand("dbo.sp_ReplaceSuperUser", conn, tx) { CommandType = CommandType.StoredProcedure })
            {
                execSp.Parameters.Add(new SqlParameter("@OutgoingUserId", SqlDbType.Int) { Value = activeSuperId });
                execSp.Parameters.Add(new SqlParameter("@CallerSessionTokenHash", SqlDbType.VarBinary, 32) { Value = tokHash });
                execSp.Parameters.Add(new SqlParameter("@IncomingExistingUserId", SqlDbType.Int) { Value = DBNull.Value });
                execSp.Parameters.Add(new SqlParameter("@IncomingFullName", SqlDbType.NVarChar, 100) { Value = "Test Successor" });
                execSp.Parameters.Add(new SqlParameter("@IncomingEmail", SqlDbType.NVarChar, 254) { Value = "test.successor.sql@fortress.local" });
                execSp.Parameters.Add(new SqlParameter("@NewSystemId", SqlDbType.NVarChar, 64) { Value = "SYS-TEST-SQL-002" });
                execSp.Parameters.Add(new SqlParameter("@NewPasswordHash", SqlDbType.VarBinary, 64) { Value = newHash });
                execSp.Parameters.Add(new SqlParameter("@NewSalt", SqlDbType.VarBinary, 32) { Value = newSalt });
                execSp.Parameters.Add(new SqlParameter("@OutgoingStatus", SqlDbType.NVarChar, 25) { Value = "Disabled" });
                execSp.Parameters.Add(new SqlParameter("@MustChangePassword", SqlDbType.Bit) { Value = false });
                var outP = new SqlParameter("@NewSuperUserId", SqlDbType.Int) { Direction = ParameterDirection.Output };
                execSp.Parameters.Add(outP);
                execSp.ExecuteNonQuery();
                newSuperId = Convert.ToInt32(outP.Value);
            }

            var auditLogger = new AuditLogger(new AuditRepository(new DatabaseConnection(LocalDbConnection)));
            auditLogger.AppendEntriesOnTransaction(conn, tx, new[]
            {
                ((int?)activeSuperId, "SUPERUSER_REPLACED", (string?)$"OutgoingUserId:{activeSuperId}|NewUserId:{newSuperId}", AuditResult.Allowed, (string?)"SqlTest", false),
                ((int?)activeSuperId, "SESSION_REVOKED_SUCCESSION", (string?)$"RevokedSessionsFor:UserId={activeSuperId}", AuditResult.Allowed, (string?)"SqlTest", false)
            });

            // Assert inside same transaction: old user disabled & session revoked, single active SuperUser = newSuperId
            using (var checkCmd = new SqlCommand(@"
                SELECT
                    (SELECT COUNT(*) FROM dbo.Users WHERE IsSystemAccount = 1 AND RoleId = 1 AND Status = 'Active') AS ActiveSuCount,
                    (SELECT Status FROM dbo.Users WHERE UserId = @ActiveSuId) AS OldStatus,
                    (SELECT IsRevoked FROM dbo.UserSessions WHERE SessionId = @Sid) AS OldSessRevoked,
                    (SELECT SystemId FROM dbo.Users WHERE UserId = @NewId) AS NewSysId;", conn, tx))
            {
                checkCmd.Parameters.Add(new SqlParameter("@ActiveSuId", SqlDbType.Int) { Value = activeSuperId });
                checkCmd.Parameters.Add(new SqlParameter("@Sid", SqlDbType.UniqueIdentifier) { Value = sessId });
                checkCmd.Parameters.Add(new SqlParameter("@NewId", SqlDbType.Int) { Value = newSuperId });
                using var rdr = checkCmd.ExecuteReader();
                Assert.True(rdr.Read());
                Assert.Equal(1, rdr.GetInt32(0));
                Assert.Equal("Disabled", rdr.GetString(1));
                Assert.True(rdr.GetBoolean(2));
                Assert.Equal("SYS-TEST-SQL-002", rdr.GetString(3));
            }
        }
        finally
        {
            // Always roll back so FortressDB keeps zero test clutter
            tx.Rollback();
        }
    }

    private static string ExtractCookieValue(string setCookieHeader, string name)
    {
        foreach (string part in setCookieHeader.Split(';', StringSplitOptions.TrimEntries))
        {
            if (part.StartsWith(name + "=", StringComparison.OrdinalIgnoreCase))
                return part[(name.Length + 1)..];
        }
        return string.Empty;
    }

    // ---- Test Fakes ----
    private sealed class InMemUserRepo : IUserRepository
    {
        private readonly List<User> _users = new();
        private int _nextId = 1;

        public void Seed(User u) { if (u.UserId == 0) u.UserId = _nextId++; else _nextId = Math.Max(_nextId, u.UserId + 1); _users.Add(u); }
        public User? GetById(int userId) => _users.FirstOrDefault(u => u.UserId == userId);
        public User? GetByEmail(string email) => _users.FirstOrDefault(u => u.EmailNormalized == email.Trim().ToUpperInvariant());
        public User? GetBySystemId(string systemId) => _users.FirstOrDefault(u => !string.IsNullOrEmpty(u.SystemId) && string.Equals(u.SystemId, systemId.Trim(), StringComparison.OrdinalIgnoreCase));
        public User? GetSystemSuperUser() => _users.FirstOrDefault(u => u.IsSystemAccount);
        public int Insert(User user) { user.UserId = _nextId++; _users.Add(user); return user.UserId; }
        public void Update(User user) { }
        public void UpdatePassword(int userId, byte[] passwordHash, byte[] salt) { var u = GetById(userId); if (u != null) { u.PasswordHash = passwordHash; u.Salt = salt; } }
        public void UpdateMustChangePassword(int userId, bool mustChangePassword) { var u = GetById(userId); if (u != null) u.MustChangePassword = mustChangePassword; }
        public void ApproveUser(int userId, int roleId, int approvedBy)
        {
            var u = GetById(userId);
            if (u != null) { u.RoleId = roleId; u.Status = AccountStatus.ApprovedPendingPassword; u.ApprovedBy = approvedBy; u.ApprovedAt = DateTime.UtcNow; }
        }
        public void RejectUser(int userId, string? reason) { var u = GetById(userId); if (u != null) { u.Status = AccountStatus.Rejected; u.RejectedReason = reason; } }
        public void UpdateStatus(int userId, string status) { var u = GetById(userId); if (u != null) u.Status = Enum.Parse<AccountStatus>(status, true); }
        public void LockUser(int userId, string? reason) { var u = GetById(userId); if (u != null) u.Status = AccountStatus.Locked; }
        public void UpdateFailedLoginState(int userId, byte failedAttempts, DateTime? lockoutExpiresAt) { }
        public void UpdateLastLogin(int userId) { }
        public void UpdateThreatScore(int userId, int threatScore) { }
        public void RecordLoginAttempt(int? userId, string email, bool success, string? deviceName, string? ipAddress) { }
        public IReadOnlyList<User> GetAll() => _users;
        public IReadOnlyList<string> GetUserPermissions(int userId)
        {
            var u = GetById(userId);
            return u?.RoleId == (int)UserRole.SuperUser
                ? new[] { "USER_MANAGE", "USER_LOCK", "USER_UNLOCK", "ROLE_CHANGE", "AUDIT_VIEW", "AUDIT_VERIFY", "THREAT_VIEW" }
                : Array.Empty<string>();
        }
    }

    private sealed class InMemRoleRepo : IRoleRepository
    {
        public IReadOnlyList<Role> GetAllRoles() => new List<Role>
        {
            new() { RoleId = 1, RoleName = "Super User" }, new() { RoleId = 2, RoleName = "Security Admin" },
            new() { RoleId = 3, RoleName = "Vault Manager" }, new() { RoleId = 4, RoleName = "Member" },
            new() { RoleId = 5, RoleName = "Guest" }, new() { RoleId = 6, RoleName = "Auditor" }
        };
        public IReadOnlyList<Permission> GetAllPermissions() => Array.Empty<Permission>();
        public Dictionary<int, IReadOnlyList<string>> GetRolePermissionsMap() => new();
    }

    private sealed class MemOtpService : IOtpService
    {
        private readonly Dictionary<(int, OtpPurpose), string> _codes = new();
        public int SendCount { get; private set; }
        public string LastCodeFor(int userId, OtpPurpose purpose) => _codes.TryGetValue((userId, purpose), out var c) ? c : "654321";
        public Task<string> GenerateAndSendOtpAsync(IUserPrincipal user, OtpPurpose purpose, string? destinationEmail = null)
        {
            OtpVerificationRules.EnsureUserEligibleForOtp(user, purpose);
            SendCount++;
            string code = ((100000 + user.UserId * 13 + SendCount) % 900000 + 100000).ToString();
            _codes[(user.UserId, purpose)] = code;
            return Task.FromResult(code);
        }
        public Task<string> GenerateAndSendApprovedSetupRecoveryOtpAsync(IUserPrincipal user)
        {
            OtpVerificationRules.EnsureUserEligibleForApprovedSetupRecovery(user);
            SendCount++;
            string code = ((200000 + user.UserId * 17 + SendCount) % 900000 + 100000).ToString();
            _codes[(user.UserId, OtpPurpose.REGISTER)] = code;
            return Task.FromResult(code);
        }
        public bool VerifyOtp(int userId, OtpPurpose purpose, string rawOtpCode) =>
            _codes.TryGetValue((userId, purpose), out var expected) && expected == rawOtpCode;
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

    private sealed class NoOpEmail : IEmailSender
    {
        public Task SendEmailAsync(string toEmail, string subject, string body, bool isHtml = false) => Task.CompletedTask;
        public Task SendOtpEmailAsync(string toEmail, string fullName, string otpCode, string purpose) => Task.CompletedTask;
        public Task SendSecurityAlertAsync(string toEmail, string adminName, string targetUserEmail, string alertReason, int threatScore) => Task.CompletedTask;
    }
}

internal static class TestSessExt
{
    public static (User User, string Token, UserSession Session) LoginSuperUserBySystemId_OrSeedMemberSession(
        this AuthenticationService _, IUserSessionRepository repo, User user)
    {
        string raw = CryptoHelper.GenerateSharingToken();
        var s = new UserSession { UserId = user.UserId, SessionTokenHash = CryptoHelper.ComputeSha256(raw), ExpiresAt = DateTime.UtcNow.AddHours(1) };
        repo.CreateSession(s);
        return (user, raw, s);
    }
}
