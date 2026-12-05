using Fortress.Modules.Module06_VaultManagement;
using Fortress.Shared.Models;
using Fortress.Modules.Module01_UserRoleManagement;
using Fortress.Core.Interfaces;
using Fortress.Core.Models.Domain;
using Fortress.Shared.Contracts;
using Fortress.Shared.Database;
using Microsoft.Data.SqlClient;
using System.Data;

namespace Fortress.Data.Repositories;

/// <summary>
/// ADO.NET repository managing persistent user sessions and 10-minute session/vault-scoped TopSecret grants.
/// </summary>
public class UserSessionRepository : BaseRepository, IUserSessionRepository, IUserSessionRevoker, ITopSecretSessionManager
{
    public UserSessionRepository(DatabaseConnection db) : base(db) { }

    public Guid CreateSession(UserSession session)
    {
        if (session.SessionId == Guid.Empty)
            session.SessionId = Guid.NewGuid();

        const string sql = @"
            INSERT INTO dbo.UserSessions
            (
                SessionId, UserId, SessionTokenHash, DeviceName, CreatedAt,
                ExpiresAt, LastActivityAt, TopSecretVaultId, TopSecretTokenExpiresAt, IsRevoked
            )
            VALUES
            (
                @SessionId, @UserId, @SessionTokenHash, @DeviceName, @CreatedAt,
                @ExpiresAt, @LastActivityAt, @TopSecretVaultId, @TopSecretTokenExpiresAt, 0
            );";

        var p = new[]
        {
            new SqlParameter("@SessionId", SqlDbType.UniqueIdentifier) { Value = session.SessionId },
            new SqlParameter("@UserId", SqlDbType.Int) { Value = session.UserId },
            new SqlParameter("@SessionTokenHash", SqlDbType.VarBinary, 32) { Value = session.SessionTokenHash },
            new SqlParameter("@DeviceName", SqlDbType.NVarChar, 150) { Value = (object?)session.DeviceName ?? DBNull.Value },
            new SqlParameter("@CreatedAt", SqlDbType.DateTime2) { Value = session.CreatedAt },
            new SqlParameter("@ExpiresAt", SqlDbType.DateTime2) { Value = session.ExpiresAt },
            new SqlParameter("@LastActivityAt", SqlDbType.DateTime2) { Value = (object?)session.LastActivityAt ?? DBNull.Value },
            new SqlParameter("@TopSecretVaultId", SqlDbType.Int) { Value = (object?)session.TopSecretVaultId ?? DBNull.Value },
            new SqlParameter("@TopSecretTokenExpiresAt", SqlDbType.DateTime2) { Value = (object?)session.TopSecretTokenExpiresAt ?? DBNull.Value }
        };

        ExecuteNonQuery(sql, p);
        return session.SessionId;
    }

    public UserSession? GetByTokenHash(byte[] tokenHash)
    {
        const string sql = "SELECT * FROM dbo.UserSessions WHERE SessionTokenHash = @TokenHash;";
        var p = new[] { new SqlParameter("@TokenHash", SqlDbType.VarBinary, 32) { Value = tokenHash } };
        return ExecuteReaderSingle(sql, MapSession, p);
    }

    public IReadOnlyList<UserSession> GetByUserId(int userId)
    {
        const string sql = "SELECT * FROM dbo.UserSessions WHERE UserId = @UserId ORDER BY CreatedAt DESC;";
        var p = new[] { new SqlParameter("@UserId", SqlDbType.Int) { Value = userId } };
        return ExecuteReader(sql, MapSession, p);
    }

    public void TouchLastActivity(Guid sessionId)
    {
        const string sql = "UPDATE dbo.UserSessions SET LastActivityAt = SYSUTCDATETIME() WHERE SessionId = @SessionId AND IsRevoked = 0;";
        var p = new[] { new SqlParameter("@SessionId", SqlDbType.UniqueIdentifier) { Value = sessionId } };
        ExecuteNonQuery(sql, p);
    }

    public void GrantTopSecretAccess(Guid sessionId, int vaultId, DateTime expiresAt)
    {
        const string sql = @"
            UPDATE dbo.UserSessions
            SET TopSecretVaultId = @VaultId,
                TopSecretTokenExpiresAt = @ExpiresAt,
                LastActivityAt = SYSUTCDATETIME()
            WHERE SessionId = @SessionId AND IsRevoked = 0;";
        var p = new[]
        {
            new SqlParameter("@SessionId", SqlDbType.UniqueIdentifier) { Value = sessionId },
            new SqlParameter("@VaultId", SqlDbType.Int) { Value = vaultId },
            new SqlParameter("@ExpiresAt", SqlDbType.DateTime2) { Value = expiresAt }
        };
        ExecuteNonQuery(sql, p);
    }

    public void RevokeSession(Guid sessionId)
    {
        const string sql = @"
            UPDATE dbo.UserSessions
            SET IsRevoked = 1,
                TopSecretVaultId = NULL,
                TopSecretTokenExpiresAt = NULL
            WHERE SessionId = @SessionId;";
        var p = new[] { new SqlParameter("@SessionId", SqlDbType.UniqueIdentifier) { Value = sessionId } };
        ExecuteNonQuery(sql, p);
    }

    public void RevokeAllForUser(int userId)
    {
        const string sql = @"
            UPDATE dbo.UserSessions
            SET IsRevoked = 1,
                TopSecretVaultId = NULL,
                TopSecretTokenExpiresAt = NULL
            WHERE UserId = @UserId AND IsRevoked = 0;";
        var p = new[] { new SqlParameter("@UserId", SqlDbType.Int) { Value = userId } };
        ExecuteNonQuery(sql, p);
    }

    private static UserSession MapSession(SqlDataReader rdr)
    {
        return new UserSession
        {
            SessionId = rdr.GetGuid(rdr.GetOrdinal("SessionId")),
            UserId = rdr.GetInt32(rdr.GetOrdinal("UserId")),
            SessionTokenHash = (byte[])rdr["SessionTokenHash"],
            DeviceName = rdr.IsDBNull(rdr.GetOrdinal("DeviceName")) ? null : rdr.GetString(rdr.GetOrdinal("DeviceName")),
            CreatedAt = DateTime.SpecifyKind(rdr.GetDateTime(rdr.GetOrdinal("CreatedAt")), DateTimeKind.Utc),
            ExpiresAt = DateTime.SpecifyKind(rdr.GetDateTime(rdr.GetOrdinal("ExpiresAt")), DateTimeKind.Utc),
            LastActivityAt = rdr.IsDBNull(rdr.GetOrdinal("LastActivityAt"))
                ? null : DateTime.SpecifyKind(rdr.GetDateTime(rdr.GetOrdinal("LastActivityAt")), DateTimeKind.Utc),
            TopSecretVaultId = rdr.IsDBNull(rdr.GetOrdinal("TopSecretVaultId"))
                ? null : rdr.GetInt32(rdr.GetOrdinal("TopSecretVaultId")),
            TopSecretTokenExpiresAt = rdr.IsDBNull(rdr.GetOrdinal("TopSecretTokenExpiresAt"))
                ? null : DateTime.SpecifyKind(rdr.GetDateTime(rdr.GetOrdinal("TopSecretTokenExpiresAt")), DateTimeKind.Utc),
            IsRevoked = rdr.GetBoolean(rdr.GetOrdinal("IsRevoked"))
        };
    }
}
