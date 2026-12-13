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

public class AuditRepository : BaseRepository, IAtomicAuditRepository
{
    private static readonly byte[] GenesisPrevHash = new byte[32];

    public AuditRepository(DatabaseConnection db) : base(db) { }

    public long InsertAuditLog(AuditEntry entry)
    {
        using var conn = Db.CreateAndOpenConnection();
        return InsertAuditLogInternal(conn, null, entry);
    }

    /// <summary>
    /// Atomically reads the latest EntryHash (with UPDLOCK, HOLDLOCK) and inserts the next
    /// chained row inside a single SQL transaction so concurrent requests cannot break PrevHash links.
    /// </summary>
    public long InsertChainedAuditLog(Func<byte[], AuditEntry> entryFactory)
    {
        if (entryFactory == null) throw new ArgumentNullException(nameof(entryFactory));

        using var conn = Db.CreateAndOpenConnection();
        using var tx = conn.BeginTransaction(IsolationLevel.Serializable);

        try
        {
            byte[] prevHash = GenesisPrevHash;
            const string latestSql = "SELECT TOP 1 EntryHash FROM dbo.AuditLog WITH (UPDLOCK, HOLDLOCK) ORDER BY LogId DESC;";
            using (var latestCmd = new SqlCommand(latestSql, conn, tx) { CommandTimeout = 60 })
            {
                object? latestObj = latestCmd.ExecuteScalar();
                if (latestObj is byte[] bytes && bytes.Length == 32)
                {
                    prevHash = bytes;
                }
            }

            AuditEntry entry = entryFactory(prevHash);
            long id = InsertAuditLogInternal(conn, tx, entry);
            tx.Commit();
            return id;
        }
        catch
        {
            try { tx.Rollback(); } catch { /* ignore rollback errors */ }
            throw;
        }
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
        int safeCount = Math.Clamp(count, 1, 5000);
        const string sql = "SELECT TOP (@Count) * FROM dbo.AuditLog ORDER BY LogId DESC;";
        return ExecuteReader(sql, MapAudit, new[] { new SqlParameter("@Count", SqlDbType.Int) { Value = safeCount } });
    }

    public IReadOnlyList<AuditEntry> Search(
        int? userId = null,
        int? roleId = null,
        string? action = null,
        string? result = null,
        bool? isOverride = null,
        DateTime? fromUtc = null,
        DateTime? toUtc = null,
        int limit = 1000)
    {
        int safeLimit = Math.Clamp(limit, 1, 5000);
        var conditions = new List<string>();
        var parameters = new List<SqlParameter>
        {
            new("@Limit", SqlDbType.Int) { Value = safeLimit }
        };

        if (userId.HasValue)
        {
            conditions.Add("AL.UserId = @UserId");
            parameters.Add(new SqlParameter("@UserId", SqlDbType.Int) { Value = userId.Value });
        }

        if (roleId.HasValue)
        {
            conditions.Add("U.RoleId = @RoleId");
            parameters.Add(new SqlParameter("@RoleId", SqlDbType.Int) { Value = roleId.Value });
        }

        if (!string.IsNullOrWhiteSpace(action))
        {
            conditions.Add("AL.Action LIKE @Action");
            parameters.Add(new SqlParameter("@Action", SqlDbType.NVarChar, 120) { Value = $"%{action.Trim()}%" });
        }

        if (!string.IsNullOrWhiteSpace(result))
        {
            conditions.Add("AL.Result = @Result");
            parameters.Add(new SqlParameter("@Result", SqlDbType.NVarChar, 20) { Value = result.Trim() });
        }

        if (isOverride.HasValue)
        {
            conditions.Add("AL.IsOverride = @IsOverride");
            parameters.Add(new SqlParameter("@IsOverride", SqlDbType.Bit) { Value = isOverride.Value });
        }

        if (fromUtc.HasValue)
        {
            conditions.Add("AL.Timestamp >= @FromUtc");
            parameters.Add(new SqlParameter("@FromUtc", SqlDbType.DateTime2) { Value = fromUtc.Value });
        }

        if (toUtc.HasValue)
        {
            conditions.Add("AL.Timestamp <= @ToUtc");
            parameters.Add(new SqlParameter("@ToUtc", SqlDbType.DateTime2) { Value = toUtc.Value });
        }

        string whereClause = conditions.Count > 0 ? "WHERE " + string.Join(" AND ", conditions) : string.Empty;
        string sql = $@"
            SELECT TOP (@Limit)
                AL.LogId, AL.Timestamp, AL.UserId, AL.Action, AL.Resource,
                AL.Result, AL.IpOrDevice, AL.IsOverride, AL.PrevHash, AL.EntryHash
            FROM dbo.AuditLog AL
            LEFT JOIN dbo.Users U ON AL.UserId = U.UserId
            {whereClause}
            ORDER BY AL.LogId DESC;";

        return ExecuteReader(sql, MapAudit, parameters.ToArray());
    }

    private static long InsertAuditLogInternal(SqlConnection conn, SqlTransaction? tx, AuditEntry entry)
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

        using var cmd = new SqlCommand(sql, conn, tx) { CommandTimeout = 60 };
        cmd.Parameters.Add(new SqlParameter("@Timestamp", SqlDbType.DateTime2) { Value = entry.Timestamp });
        cmd.Parameters.Add(new SqlParameter("@UserId", SqlDbType.Int) { Value = (object?)entry.UserId ?? DBNull.Value });
        cmd.Parameters.Add(new SqlParameter("@Action", SqlDbType.NVarChar, 100) { Value = entry.Action });
        cmd.Parameters.Add(new SqlParameter("@Resource", SqlDbType.NVarChar, 250) { Value = (object?)entry.Resource ?? DBNull.Value });
        cmd.Parameters.Add(new SqlParameter("@Result", SqlDbType.NVarChar, 20) { Value = entry.Result.ToString() });
        cmd.Parameters.Add(new SqlParameter("@IpOrDevice", SqlDbType.NVarChar, 150) { Value = (object?)entry.IpOrDevice ?? DBNull.Value });
        cmd.Parameters.Add(new SqlParameter("@IsOverride", SqlDbType.Bit) { Value = entry.IsOverride });
        cmd.Parameters.Add(new SqlParameter("@PrevHash", SqlDbType.VarBinary, 32) { Value = (object?)entry.PrevHash ?? DBNull.Value });
        cmd.Parameters.Add(new SqlParameter("@EntryHash", SqlDbType.VarBinary, 32) { Value = entry.EntryHash });

        object? scalar = cmd.ExecuteScalar();
        long id = scalar == null || scalar == DBNull.Value ? 0L : Convert.ToInt64(scalar);
        entry.LogId = id;
        return id;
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
            EntryHash = rdr.IsDBNull(rdr.GetOrdinal("EntryHash")) ? Array.Empty<byte>() : (byte[])rdr["EntryHash"]
        };
    }
}
