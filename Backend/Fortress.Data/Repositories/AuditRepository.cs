using Fortress.Shared.Contracts;
using Fortress.Shared.Models;
using Fortress.Modules.Module01_UserRoleManagement;
using Fortress.Shared.Enums;
using Fortress.Core.Interfaces;
using Fortress.Core.Models.Domain;
using Fortress.Shared.Database;
using Microsoft.Data.SqlClient;
using System.Data;

namespace Fortress.Data.Repositories;

public class AuditRepository : BaseRepository, IAuditRepository
{
    public AuditRepository(DatabaseConnection db) : base(db) { }

    public long InsertAuditLog(AuditEntry entry)
    {
        const string sql = @"
            INSERT INTO dbo.AuditLog
            (
                Timestamp, UserId, Action, Resource, Result, IpOrDevice, IsOverride, PrevHash, EntryHash
            )
            VALUES
            (
                @Timestamp, @UserId, @Action, @Resource, @Result, @IpOrDevice, @IsOverride, @PrevHash, @EntryHash
            );
            SELECT CAST(SCOPE_IDENTITY() AS BIGINT);";

        var p = new[]
        {
            new SqlParameter("@Timestamp", SqlDbType.DateTime2) { Value = entry.Timestamp },
            new SqlParameter("@UserId", SqlDbType.Int) { Value = (object?)entry.UserId ?? DBNull.Value },
            new SqlParameter("@Action", SqlDbType.NVarChar, 100) { Value = entry.Action },
            new SqlParameter("@Resource", SqlDbType.NVarChar, 250) { Value = (object?)entry.Resource ?? DBNull.Value },
            new SqlParameter("@Result", SqlDbType.NVarChar, 20) { Value = entry.Result.ToString() },
            new SqlParameter("@IpOrDevice", SqlDbType.NVarChar, 150) { Value = (object?)entry.IpOrDevice ?? DBNull.Value },
            new SqlParameter("@IsOverride", SqlDbType.Bit) { Value = entry.IsOverride },
            new SqlParameter("@PrevHash", SqlDbType.VarBinary, 32) { Value = (object?)entry.PrevHash ?? DBNull.Value },
            new SqlParameter("@EntryHash", SqlDbType.VarBinary, 32) { Value = entry.EntryHash }
        };

        long id = ExecuteScalar<long>(sql, p);
        entry.LogId = id;
        return id;
    }

    public AuditEntry? GetLatestEntry()
    {
        const string sql = "SELECT TOP 1 * FROM dbo.AuditLog ORDER BY LogId DESC;";
        return ExecuteReaderSingle(sql, MapAudit);
    }

    public IReadOnlyList<AuditEntry> GetAllChronological()
    {
        const string sql = "SELECT * FROM dbo.AuditLog ORDER BY LogId ASC;";
        return ExecuteReader(sql, MapAudit);
    }

    public IReadOnlyList<AuditEntry> GetRecent(int count)
    {
        string sql = $"SELECT TOP ({count}) * FROM dbo.AuditLog ORDER BY LogId DESC;";
        return ExecuteReader(sql, MapAudit);
    }

    private static AuditEntry MapAudit(SqlDataReader rdr)
    {
        string resultStr = rdr.GetString(rdr.GetOrdinal("Result"));
        Enum.TryParse<AuditResult>(resultStr, out var result);

        return new AuditEntry
        {
            LogId = rdr.GetInt64(rdr.GetOrdinal("LogId")),
            Timestamp = DateTime.SpecifyKind(rdr.GetDateTime(rdr.GetOrdinal("Timestamp")), DateTimeKind.Utc),
            UserId = rdr.IsDBNull(rdr.GetOrdinal("UserId")) ? null : rdr.GetInt32(rdr.GetOrdinal("UserId")),
            Action = rdr.GetString(rdr.GetOrdinal("Action")),
            Resource = rdr.IsDBNull(rdr.GetOrdinal("Resource")) ? null : rdr.GetString(rdr.GetOrdinal("Resource")),
            Result = result,
            IpOrDevice = rdr.IsDBNull(rdr.GetOrdinal("IpOrDevice")) ? null : rdr.GetString(rdr.GetOrdinal("IpOrDevice")),
            IsOverride = rdr.GetBoolean(rdr.GetOrdinal("IsOverride")),
            PrevHash = rdr.IsDBNull(rdr.GetOrdinal("PrevHash")) ? null : (byte[])rdr["PrevHash"],
            EntryHash = (byte[])rdr["EntryHash"]
        };
    }
}
