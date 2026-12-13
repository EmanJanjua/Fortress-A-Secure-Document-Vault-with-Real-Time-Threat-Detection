using System.Data;
using Fortress.Core.Interfaces;
using Fortress.Core.Models.Domain;
using Fortress.Shared.Database;
using Fortress.Shared.Enums;
using Microsoft.Data.SqlClient;

namespace Fortress.Data.Repositories;

public class OtpRepository : BaseRepository, IOtpRepository
{
    public OtpRepository(DatabaseConnection db) : base(db) { }

    public int SaveOtp(OtpCode otp)
    {
        using var conn = Db.CreateAndOpenConnection();
        using var tx = conn.BeginTransaction();
        try
        {
            const string invalidateSql = @"
                UPDATE dbo.OtpCodes
                SET IsUsed = 1
                WHERE UserId = @UserId AND Purpose = @Purpose AND IsUsed = 0;";

            var invalidateParams = new[]
            {
                new SqlParameter("@UserId", SqlDbType.Int) { Value = otp.UserId },
                new SqlParameter("@Purpose", SqlDbType.NVarChar, 30) { Value = otp.Purpose.ToString() }
            };
            ExecuteNonQuery(invalidateSql, invalidateParams, CommandType.Text, tx);

            const string insertSql = @"
                INSERT INTO dbo.OtpCodes
                (
                    UserId, CodeHash, Salt, Purpose, ExpiresAt, Attempts, ResendCount, LastSentAt, IsUsed, CreatedAt
                )
                VALUES
                (
                    @UserId, @CodeHash, @Salt, @Purpose, @ExpiresAt, @Attempts, @ResendCount, SYSUTCDATETIME(), 0, SYSUTCDATETIME()
                );
                SELECT CAST(SCOPE_IDENTITY() AS INT);";

            var insertParams = new[]
            {
                new SqlParameter("@UserId", SqlDbType.Int) { Value = otp.UserId },
                new SqlParameter("@CodeHash", SqlDbType.VarBinary, 32) { Value = otp.CodeHash },
                new SqlParameter("@Salt", SqlDbType.VarBinary, 32) { Value = otp.Salt },
                new SqlParameter("@Purpose", SqlDbType.NVarChar, 30) { Value = otp.Purpose.ToString() },
                new SqlParameter("@ExpiresAt", SqlDbType.DateTime2) { Value = otp.ExpiresAt },
                new SqlParameter("@Attempts", SqlDbType.Int) { Value = otp.Attempts },
                new SqlParameter("@ResendCount", SqlDbType.Int) { Value = Math.Clamp(otp.ResendCount, 0, 3) }
            };

            int id = ExecuteScalar<int>(insertSql, insertParams, CommandType.Text, tx);
            tx.Commit();
            otp.OtpId = id;
            return id;
        }
        catch
        {
            tx.Rollback();
            throw;
        }
    }

    public OtpCode? GetActiveOtp(int userId, string purpose)
    {
        const string sql = @"
            SELECT TOP 1 *
            FROM dbo.OtpCodes
            WHERE UserId = @UserId AND Purpose = @Purpose AND IsUsed = 0
            ORDER BY CreatedAt DESC;";

        var p = new[]
        {
            new SqlParameter("@UserId", SqlDbType.Int) { Value = userId },
            new SqlParameter("@Purpose", SqlDbType.NVarChar, 30) { Value = purpose }
        };

        return ExecuteReaderSingle(sql, MapOtp, p);
    }

    public bool TryMarkOtpUsed(int otpId, int maxAttempts = 3)
    {
        const string sql = @"
            UPDATE dbo.OtpCodes
            SET IsUsed = 1
            WHERE OtpId = @OtpId
              AND IsUsed = 0
              AND Attempts < @MaxAttempts
              AND ExpiresAt > SYSUTCDATETIME();";

        var p = new[]
        {
            new SqlParameter("@OtpId", SqlDbType.Int) { Value = otpId },
            new SqlParameter("@MaxAttempts", SqlDbType.Int) { Value = maxAttempts }
        };

        return ExecuteNonQuery(sql, p) == 1;
    }

    public void MarkOtpUsed(int otpId)
    {
        const string sql = "UPDATE dbo.OtpCodes SET IsUsed = 1 WHERE OtpId = @OtpId;";
        var p = new[] { new SqlParameter("@OtpId", SqlDbType.Int) { Value = otpId } };
        ExecuteNonQuery(sql, p);
    }

    public void IncrementAttempts(int otpId)
    {
        const string sql = @"
            UPDATE dbo.OtpCodes
            SET Attempts = Attempts + 1
            WHERE OtpId = @OtpId AND IsUsed = 0 AND Attempts < 3;";
        var p = new[] { new SqlParameter("@OtpId", SqlDbType.Int) { Value = otpId } };
        ExecuteNonQuery(sql, p);
    }

    public int GetRecentResendCount(int userId, string purpose, TimeSpan window)
    {
        const string sql = @"
            SELECT COUNT(*)
            FROM dbo.OtpCodes
            WHERE UserId = @UserId AND Purpose = @Purpose AND CreatedAt >= @Threshold;";

        var threshold = DateTime.UtcNow.Subtract(window);
        var p = new[]
        {
            new SqlParameter("@UserId", SqlDbType.Int) { Value = userId },
            new SqlParameter("@Purpose", SqlDbType.NVarChar, 30) { Value = purpose },
            new SqlParameter("@Threshold", SqlDbType.DateTime2) { Value = threshold }
        };

        return ExecuteScalar<int>(sql, p);
    }

    private static OtpCode MapOtp(SqlDataReader rdr)
    {
        string purposeStr = rdr.GetString(rdr.GetOrdinal("Purpose"));
        if (!Enum.TryParse<OtpPurpose>(purposeStr, out var purpose))
            throw new InvalidOperationException($"Unknown OTP purpose '{purposeStr}' in dbo.OtpCodes.");

        return new OtpCode
        {
            OtpId = rdr.GetInt32(rdr.GetOrdinal("OtpId")),
            UserId = rdr.GetInt32(rdr.GetOrdinal("UserId")),
            CodeHash = (byte[])rdr["CodeHash"],
            Salt = (byte[])rdr["Salt"],
            Purpose = purpose,
            ExpiresAt = DateTime.SpecifyKind(rdr.GetDateTime(rdr.GetOrdinal("ExpiresAt")), DateTimeKind.Utc),
            Attempts = rdr.GetInt32(rdr.GetOrdinal("Attempts")),
            ResendCount = rdr.GetInt32(rdr.GetOrdinal("ResendCount")),
            LastSentAt = DateTime.SpecifyKind(rdr.GetDateTime(rdr.GetOrdinal("LastSentAt")), DateTimeKind.Utc),
            IsUsed = rdr.GetBoolean(rdr.GetOrdinal("IsUsed")),
            CreatedAt = DateTime.SpecifyKind(rdr.GetDateTime(rdr.GetOrdinal("CreatedAt")), DateTimeKind.Utc)
        };
    }
}
