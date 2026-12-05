using Fortress.Shared.Contracts;
using Fortress.Shared.Models;
using Fortress.Modules.Module01_UserRoleManagement;
using Fortress.Core.Interfaces;
using Fortress.Core.Models.Domain;
using Fortress.Shared.Database;
using Microsoft.Data.SqlClient;
using System.Data;

namespace Fortress.Data.Repositories;

public class ThreatRepository : BaseRepository, IThreatRepository
{
    public ThreatRepository(DatabaseConnection db) : base(db) { }

    public void InsertEvent(ThreatEvent threatEvent)
    {
        const string sql = @"
            INSERT INTO dbo.ThreatEvents (UserId, EventType, Points, Description, CreatedAt)
            VALUES (@UserId, @EventType, @Points, @Description, SYSUTCDATETIME());
            SELECT CAST(SCOPE_IDENTITY() AS INT);";

        var p = new[]
        {
            new SqlParameter("@UserId", SqlDbType.Int) { Value = threatEvent.UserId },
            new SqlParameter("@EventType", SqlDbType.NVarChar, 60) { Value = threatEvent.EventType },
            new SqlParameter("@Points", SqlDbType.Int) { Value = threatEvent.Points },
            new SqlParameter("@Description", SqlDbType.NVarChar, 250) { Value = (object?)threatEvent.Description ?? DBNull.Value }
        };

        int id = ExecuteScalar<int>(sql, p);
        threatEvent.EventId = id;
    }

    public ThreatRule? GetRule(string eventType)
    {
        const string sql = "SELECT * FROM dbo.ThreatRules WHERE EventType = @EventType AND IsEnabled = 1;";
        var p = new[] { new SqlParameter("@EventType", SqlDbType.NVarChar, 60) { Value = eventType } };
        return ExecuteReaderSingle(sql, MapRule, p);
    }

    public IReadOnlyList<ThreatRule> GetAllRules()
    {
        const string sql = "SELECT * FROM dbo.ThreatRules ORDER BY Points DESC;";
        return ExecuteReader(sql, MapRule);
    }

    public IReadOnlyList<ThreatEvent> GetRecentAllEvents(int count = 100)
    {
        string sql = $"SELECT TOP ({count}) * FROM dbo.ThreatEvents ORDER BY CreatedAt DESC;";
        return ExecuteReader(sql, MapEvent);
    }

    public void UpdateRule(string eventType, int points, bool isEnabled)
    {
        const string sql = @"
            UPDATE dbo.ThreatRules
            SET Points = @Points,
                IsEnabled = @IsEnabled,
                UpdatedAt = SYSUTCDATETIME()
            WHERE EventType = @EventType;";
        var p = new[]
        {
            new SqlParameter("@EventType", SqlDbType.NVarChar, 60) { Value = eventType },
            new SqlParameter("@Points", SqlDbType.Int) { Value = points },
            new SqlParameter("@IsEnabled", SqlDbType.Bit) { Value = isEnabled }
        };
        ExecuteNonQuery(sql, p);
    }

    public IReadOnlyList<ThreatEvent> GetRecentEvents(int userId, TimeSpan window)
    {
        const string sql = @"
            SELECT * FROM dbo.ThreatEvents
            WHERE UserId = @UserId AND CreatedAt >= @Threshold
            ORDER BY CreatedAt DESC;";

        var threshold = DateTime.UtcNow.Subtract(window);
        var p = new[]
        {
            new SqlParameter("@UserId", SqlDbType.Int) { Value = userId },
            new SqlParameter("@Threshold", SqlDbType.DateTime2) { Value = threshold }
        };

        return ExecuteReader(sql, MapEvent, p);
    }

    public int GetUserRecentEventCount(int userId, string eventType, TimeSpan window)
    {
        const string sql = @"
            SELECT COUNT(*) FROM dbo.ThreatEvents
            WHERE UserId = @UserId AND EventType = @EventType AND CreatedAt >= @Threshold;";

        var threshold = DateTime.UtcNow.Subtract(window);
        var p = new[]
        {
            new SqlParameter("@UserId", SqlDbType.Int) { Value = userId },
            new SqlParameter("@EventType", SqlDbType.NVarChar, 60) { Value = eventType },
            new SqlParameter("@Threshold", SqlDbType.DateTime2) { Value = threshold }
        };

        return ExecuteScalar<int>(sql, p);
    }

    private static ThreatRule MapRule(SqlDataReader rdr)
    {
        return new ThreatRule
        {
            EventType = rdr.GetString(rdr.GetOrdinal("EventType")),
            Points = rdr.GetInt32(rdr.GetOrdinal("Points")),
            IsEnabled = rdr.GetBoolean(rdr.GetOrdinal("IsEnabled")),
            Description = rdr.IsDBNull(rdr.GetOrdinal("Description")) ? null : rdr.GetString(rdr.GetOrdinal("Description")),
            UpdatedAt = rdr.GetDateTime(rdr.GetOrdinal("UpdatedAt"))
        };
    }

    private static ThreatEvent MapEvent(SqlDataReader rdr)
    {
        return new ThreatEvent
        {
            EventId = rdr.GetInt32(rdr.GetOrdinal("EventId")),
            UserId = rdr.GetInt32(rdr.GetOrdinal("UserId")),
            EventType = rdr.GetString(rdr.GetOrdinal("EventType")),
            Points = rdr.GetInt32(rdr.GetOrdinal("Points")),
            Description = rdr.IsDBNull(rdr.GetOrdinal("Description")) ? null : rdr.GetString(rdr.GetOrdinal("Description")),
            CreatedAt = rdr.GetDateTime(rdr.GetOrdinal("CreatedAt"))
        };
    }
}
