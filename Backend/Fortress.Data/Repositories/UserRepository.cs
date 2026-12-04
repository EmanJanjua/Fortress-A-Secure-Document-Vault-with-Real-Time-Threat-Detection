using Fortress.Core.Enums;
using Fortress.Core.Factories;
using Fortress.Core.Interfaces;
using Fortress.Core.Models.Domain.Users;
using Fortress.Data.Connection;
using Microsoft.Data.SqlClient;
using System.Data;

namespace Fortress.Data.Repositories;

public class UserRepository : BaseRepository, IUserRepository
{
    public UserRepository(DatabaseConnection db) : base(db) { }

    public User? GetById(int userId)
    {
        const string sql = "SELECT * FROM dbo.Users WHERE UserId = @UserId;";
        var p = new[] { new SqlParameter("@UserId", SqlDbType.Int) { Value = userId } };
        return ExecuteReaderSingle(sql, MapUser, p);
    }

    public User? GetByEmail(string email)
    {
        const string sql = "SELECT * FROM dbo.Users WHERE EmailNormalized = @EmailNormalized;";
        var p = new[] { new SqlParameter("@EmailNormalized", SqlDbType.NVarChar, 254) { Value = email.Trim().ToUpperInvariant() } };
        return ExecuteReaderSingle(sql, MapUser, p);
    }

    public int Insert(User user)
    {
        const string sql = @"
            INSERT INTO dbo.Users
            (
                FullName, Email, EmailNormalized, PasswordHash, Salt, RoleId, Status,
                ExpiryDate, ThreatScore, IsSystemAccount, CreatedAt
            )
            VALUES
            (
                @FullName, @Email, @EmailNormalized, @PasswordHash, @Salt, @RoleId, @Status,
                @ExpiryDate, @ThreatScore, @IsSystemAccount, SYSUTCDATETIME()
            );
            SELECT CAST(SCOPE_IDENTITY() AS INT);";

        var p = new[]
        {
            new SqlParameter("@FullName", SqlDbType.NVarChar, 100) { Value = user.FullName },
            new SqlParameter("@Email", SqlDbType.NVarChar, 254) { Value = user.Email },
            new SqlParameter("@EmailNormalized", SqlDbType.NVarChar, 254) { Value = user.EmailNormalized },
            new SqlParameter("@PasswordHash", SqlDbType.VarBinary, 64) { Value = user.PasswordHash },
            new SqlParameter("@Salt", SqlDbType.VarBinary, 32) { Value = user.Salt },
            new SqlParameter("@RoleId", SqlDbType.Int) { Value = user.RoleId },
            new SqlParameter("@Status", SqlDbType.NVarChar, 25) { Value = user.Status.ToString() },
            new SqlParameter("@ExpiryDate", SqlDbType.DateTime2) { Value = (object?)user.ExpiryDate ?? DBNull.Value },
            new SqlParameter("@ThreatScore", SqlDbType.Int) { Value = user.ThreatScore },
            new SqlParameter("@IsSystemAccount", SqlDbType.Bit) { Value = user.IsSystemAccount }
        };

        int id = ExecuteScalar<int>(sql, p);
        user.UserId = id;
        return id;
    }

    public void Update(User user)
    {
        const string sql = @"
            UPDATE dbo.Users
            SET FullName = @FullName,
                RoleId = @RoleId,
                Status = @Status,
                ThreatScore = @ThreatScore,
                ExpiryDate = @ExpiryDate,
                UpdatedAt = SYSUTCDATETIME()
            WHERE UserId = @UserId;";

        var p = new[]
        {
            new SqlParameter("@UserId", SqlDbType.Int) { Value = user.UserId },
            new SqlParameter("@FullName", SqlDbType.NVarChar, 100) { Value = user.FullName },
            new SqlParameter("@RoleId", SqlDbType.Int) { Value = user.RoleId },
            new SqlParameter("@Status", SqlDbType.NVarChar, 25) { Value = user.Status.ToString() },
            new SqlParameter("@ThreatScore", SqlDbType.Int) { Value = user.ThreatScore },
            new SqlParameter("@ExpiryDate", SqlDbType.DateTime2) { Value = (object?)user.ExpiryDate ?? DBNull.Value }
        };

        ExecuteNonQuery(sql, p);
    }

    public void UpdateStatus(int userId, string status)
    {
        const string sql = "UPDATE dbo.Users SET Status = @Status, UpdatedAt = SYSUTCDATETIME() WHERE UserId = @UserId;";
        var p = new[]
        {
            new SqlParameter("@UserId", SqlDbType.Int) { Value = userId },
            new SqlParameter("@Status", SqlDbType.NVarChar, 25) { Value = status }
        };
        ExecuteNonQuery(sql, p);
    }

    public void UpdatePassword(int userId, byte[] passwordHash, byte[] salt)
    {
        const string sql = @"
            UPDATE dbo.Users
            SET PasswordHash = @PasswordHash,
                Salt = @Salt,
                UpdatedAt = SYSUTCDATETIME()
            WHERE UserId = @UserId;";
        var p = new[]
        {
            new SqlParameter("@UserId", SqlDbType.Int) { Value = userId },
            new SqlParameter("@PasswordHash", SqlDbType.VarBinary, 64) { Value = passwordHash },
            new SqlParameter("@Salt", SqlDbType.VarBinary, 32) { Value = salt }
        };
        ExecuteNonQuery(sql, p);
    }

    public void LockUser(int userId, string? reason)
    {
        const string sql = @"
            UPDATE dbo.Users
            SET Status = 'Locked',
                LockoutReason = @Reason,
                LockedAt = SYSUTCDATETIME(),
                UpdatedAt = SYSUTCDATETIME()
            WHERE UserId = @UserId AND IsSystemAccount = 0;";
        var p = new[]
        {
            new SqlParameter("@UserId", SqlDbType.Int) { Value = userId },
            new SqlParameter("@Reason", SqlDbType.NVarChar, 255) { Value = (object?)reason ?? DBNull.Value }
        };
        ExecuteNonQuery(sql, p);
    }

    public void UpdateFailedLoginState(int userId, byte failedAttempts, DateTime? lockoutExpiresAt)
    {
        const string sql = @"
            UPDATE dbo.Users
            SET FailedLoginAttempts = @FailedAttempts,
                LockoutExpiresAt = @LockoutExpiresAt,
                UpdatedAt = SYSUTCDATETIME()
            WHERE UserId = @UserId;";
        var p = new[]
        {
            new SqlParameter("@UserId", SqlDbType.Int) { Value = userId },
            new SqlParameter("@FailedAttempts", SqlDbType.TinyInt) { Value = failedAttempts },
            new SqlParameter("@LockoutExpiresAt", SqlDbType.DateTime2) { Value = (object?)lockoutExpiresAt ?? DBNull.Value }
        };
        ExecuteNonQuery(sql, p);
    }

    public void UpdateLastLogin(int userId)
    {
        const string sql = "UPDATE dbo.Users SET LastLoginAt = SYSUTCDATETIME(), UpdatedAt = SYSUTCDATETIME() WHERE UserId = @UserId;";
        var p = new[] { new SqlParameter("@UserId", SqlDbType.Int) { Value = userId } };
        ExecuteNonQuery(sql, p);
    }

    public void UpdateThreatScore(int userId, int threatScore)
    {
        const string sql = "UPDATE dbo.Users SET ThreatScore = @ThreatScore, UpdatedAt = SYSUTCDATETIME() WHERE UserId = @UserId;";
        var p = new[]
        {
            new SqlParameter("@UserId", SqlDbType.Int) { Value = userId },
            new SqlParameter("@ThreatScore", SqlDbType.Int) { Value = threatScore }
        };
        ExecuteNonQuery(sql, p);
    }

    public void RecordLoginAttempt(int? userId, string email, bool success, string? deviceName, string? ipAddress)
    {
        const string sql = @"
            INSERT INTO dbo.LoginAttempts (UserId, Email, Success, Timestamp, DeviceName, IpAddress)
            VALUES (@UserId, @Email, @Success, SYSUTCDATETIME(), @DeviceName, @IpAddress);";

        var p = new[]
        {
            new SqlParameter("@UserId", SqlDbType.Int) { Value = (object?)userId ?? DBNull.Value },
            new SqlParameter("@Email", SqlDbType.NVarChar, 254) { Value = email },
            new SqlParameter("@Success", SqlDbType.Bit) { Value = success },
            new SqlParameter("@DeviceName", SqlDbType.NVarChar, 150) { Value = (object?)deviceName ?? DBNull.Value },
            new SqlParameter("@IpAddress", SqlDbType.NVarChar, 45) { Value = (object?)ipAddress ?? DBNull.Value }
        };

        ExecuteNonQuery(sql, p);
    }

    public IReadOnlyList<User> GetAll()
    {
        const string sql = "SELECT * FROM dbo.Users ORDER BY UserId ASC;";
        return ExecuteReader(sql, MapUser);
    }

    public IReadOnlyList<string> GetUserPermissions(int userId)
    {
        const string sql = "EXEC dbo.sp_GetUserPermissions @UserId = @UserId;";
        var p = new[] { new SqlParameter("@UserId", SqlDbType.Int) { Value = userId } };
        return ExecuteReader(sql, rdr => rdr.GetString(rdr.GetOrdinal("Code")), p);
    }

    private static User MapUser(SqlDataReader rdr)
    {
        int roleId = rdr.GetInt32(rdr.GetOrdinal("RoleId"));
        int userId = rdr.GetInt32(rdr.GetOrdinal("UserId"));
        string fullName = rdr.GetString(rdr.GetOrdinal("FullName"));
        string email = rdr.GetString(rdr.GetOrdinal("Email"));
        string emailNormalized = rdr.GetString(rdr.GetOrdinal("EmailNormalized"));
        byte[] passwordHash = (byte[])rdr["PasswordHash"];
        byte[] salt = (byte[])rdr["Salt"];
        string statusStr = rdr.GetString(rdr.GetOrdinal("Status"));
        Enum.TryParse<AccountStatus>(statusStr, out var status);
        int threatScore = rdr.GetInt32(rdr.GetOrdinal("ThreatScore"));
        bool isSystemAccount = rdr.GetBoolean(rdr.GetOrdinal("IsSystemAccount"));
        DateTime? expiryDate = rdr.IsDBNull(rdr.GetOrdinal("ExpiryDate")) ? null : rdr.GetDateTime(rdr.GetOrdinal("ExpiryDate"));
        DateTime createdAt = rdr.GetDateTime(rdr.GetOrdinal("CreatedAt"));
        DateTime? updatedAt = rdr.IsDBNull(rdr.GetOrdinal("UpdatedAt")) ? null : rdr.GetDateTime(rdr.GetOrdinal("UpdatedAt"));
        DateTime? lastLoginAt = rdr.IsDBNull(rdr.GetOrdinal("LastLoginAt")) ? null : rdr.GetDateTime(rdr.GetOrdinal("LastLoginAt"));
        byte failedAttempts = HasColumn(rdr, "FailedLoginAttempts") && !rdr.IsDBNull(rdr.GetOrdinal("FailedLoginAttempts"))
            ? rdr.GetByte(rdr.GetOrdinal("FailedLoginAttempts")) : (byte)0;
        DateTime? lockoutExpiresAt = HasColumn(rdr, "LockoutExpiresAt") && !rdr.IsDBNull(rdr.GetOrdinal("LockoutExpiresAt"))
            ? rdr.GetDateTime(rdr.GetOrdinal("LockoutExpiresAt")) : null;
        string? lockoutReason = HasColumn(rdr, "LockoutReason") && !rdr.IsDBNull(rdr.GetOrdinal("LockoutReason"))
            ? rdr.GetString(rdr.GetOrdinal("LockoutReason")) : null;
        DateTime? lockedAt = HasColumn(rdr, "LockedAt") && !rdr.IsDBNull(rdr.GetOrdinal("LockedAt"))
            ? rdr.GetDateTime(rdr.GetOrdinal("LockedAt")) : null;

        return UserFactory.CreateUser(
            roleId, userId, fullName, email, emailNormalized, passwordHash, salt,
            status, threatScore, isSystemAccount, expiryDate, createdAt, updatedAt, lastLoginAt,
            failedAttempts, lockoutExpiresAt, lockoutReason, lockedAt);
    }

    private static bool HasColumn(SqlDataReader reader, string columnName)
    {
        for (int i = 0; i < reader.FieldCount; i++)
        {
            if (string.Equals(reader.GetName(i), columnName, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }
}
