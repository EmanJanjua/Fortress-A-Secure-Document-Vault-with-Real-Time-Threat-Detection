using Fortress.Shared.Database;

namespace Fortress.Modules.Module11_ThreatDetection;

/// <summary>
/// Module 11: Basic OOP suspicious-activity detector
/// (PDF Page 8: unusual hour login, rapid excess file downloads, unrecognized device login).
/// </summary>
public static class ThreatDetector
{
    public static bool IsUnusualHour(DateTime utcNow)
    {
        return utcNow.Hour < 6 || utcNow.Hour > 23;
    }

    public static bool HasExcessDownloads(DatabaseConnection? db, int userId, int threshold = 5, int windowMinutes = 2)
    {
        if (db == null)
            return false;

        try
        {
            using var conn = db.CreateAndOpenConnection();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = @"
                SELECT COUNT(*)
                FROM dbo.AuditLog
                WHERE UserId = @UserId
                  AND Action = 'FILE_DOWNLOAD'
                  AND Timestamp >= DATEADD(MINUTE, -@WindowMinutes, SYSUTCDATETIME());";
            cmd.Parameters.AddWithValue("@UserId", userId);
            cmd.Parameters.AddWithValue("@WindowMinutes", windowMinutes);
            int recentCount = Convert.ToInt32(cmd.ExecuteScalar() ?? 0);
            return recentCount > threshold;
        }
        catch
        {
            return false;
        }
    }

    public static bool IsUnrecognizedDevice(DatabaseConnection? db, int userId, string? deviceName)
    {
        if (db == null || string.IsNullOrWhiteSpace(deviceName))
            return false;

        try
        {
            using var conn = db.CreateAndOpenConnection();

            using var priorCmd = conn.CreateCommand();
            priorCmd.CommandText = "SELECT COUNT(*) FROM dbo.LoginAttempts WHERE UserId = @UserId AND Success = 1;";
            priorCmd.Parameters.AddWithValue("@UserId", userId);
            int totalSuccessful = Convert.ToInt32(priorCmd.ExecuteScalar() ?? 0);
            if (totalSuccessful == 0)
                return false;

            using var deviceCmd = conn.CreateCommand();
            deviceCmd.CommandText = "SELECT COUNT(*) FROM dbo.LoginAttempts WHERE UserId = @UserId AND Success = 1 AND DeviceName = @DeviceName;";
            deviceCmd.Parameters.AddWithValue("@UserId", userId);
            deviceCmd.Parameters.AddWithValue("@DeviceName", deviceName.Trim());
            int seenDevice = Convert.ToInt32(deviceCmd.ExecuteScalar() ?? 0);
            return seenDevice == 0;
        }
        catch
        {
            return false;
        }
    }
}
