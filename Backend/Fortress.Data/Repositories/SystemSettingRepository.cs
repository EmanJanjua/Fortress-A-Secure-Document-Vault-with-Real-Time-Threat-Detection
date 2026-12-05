using Fortress.Shared.Contracts;
using Fortress.Shared.Models;
using Fortress.Modules.Module01_UserRoleManagement;
using Fortress.Core.Interfaces;
using Fortress.Core.Models.Domain;
using Fortress.Shared.Database;
using Microsoft.Data.SqlClient;
using System.Data;

namespace Fortress.Data.Repositories;

/// <summary>
/// ADO.NET repository for reading and updating system configuration values in dbo.SystemSettings.
/// </summary>
public class SystemSettingRepository : BaseRepository, ISystemSettingRepository
{
    public SystemSettingRepository(DatabaseConnection db) : base(db) { }

    public IReadOnlyList<SystemSetting> GetAll()
    {
        const string sql = "SELECT * FROM dbo.SystemSettings ORDER BY SettingId ASC;";
        return ExecuteReader(sql, MapSetting);
    }

    public SystemSetting? GetByKey(string key)
    {
        const string sql = "SELECT * FROM dbo.SystemSettings WHERE SettingKey = @Key;";
        var p = new[] { new SqlParameter("@Key", SqlDbType.NVarChar, 100) { Value = key } };
        return ExecuteReaderSingle(sql, MapSetting, p);
    }

    public void UpsertSetting(string key, string value, string? description = null)
    {
        const string sql = @"
            MERGE dbo.SystemSettings AS target
            USING (SELECT @Key AS SettingKey) AS src
            ON (target.SettingKey = src.SettingKey)
            WHEN MATCHED THEN
                UPDATE SET SettingValue = @Value, UpdatedAt = SYSUTCDATETIME()
            WHEN NOT MATCHED THEN
                INSERT (SettingKey, SettingValue, Description, UpdatedAt)
                VALUES (@Key, @Value, @Description, SYSUTCDATETIME());";

        var p = new[]
        {
            new SqlParameter("@Key", SqlDbType.NVarChar, 100) { Value = key },
            new SqlParameter("@Value", SqlDbType.NVarChar, 500) { Value = value },
            new SqlParameter("@Description", SqlDbType.NVarChar, 250) { Value = (object?)description ?? DBNull.Value }
        };
        ExecuteNonQuery(sql, p);
    }

    private static SystemSetting MapSetting(SqlDataReader rdr) => new()
    {
        SettingId = rdr.GetInt32(rdr.GetOrdinal("SettingId")),
        SettingKey = rdr.GetString(rdr.GetOrdinal("SettingKey")),
        SettingValue = rdr.GetString(rdr.GetOrdinal("SettingValue")),
        Description = rdr.IsDBNull(rdr.GetOrdinal("Description")) ? null : rdr.GetString(rdr.GetOrdinal("Description")),
        UpdatedAt = DateTime.SpecifyKind(rdr.GetDateTime(rdr.GetOrdinal("UpdatedAt")), DateTimeKind.Utc)
    };
}
