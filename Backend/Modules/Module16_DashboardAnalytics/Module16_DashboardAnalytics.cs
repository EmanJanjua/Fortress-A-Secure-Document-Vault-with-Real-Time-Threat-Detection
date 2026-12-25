using System.Text;
using Fortress.Shared.Database;

namespace Fortress.Modules.Module16_DashboardAnalytics;

/// <summary>
/// Basic OOP model holding the 4 PDF-required security analytics metrics:
/// failed logins count, highest threat-score user, locked accounts count, and peak suspicious day.
/// </summary>
public class SecurityAnalyticsSummary
{
    public int FailedLoginsCount { get; set; }
    public int LockedAccountsCount { get; set; }
    public int HighestThreatUserId { get; set; }
    public string HighestThreatUserName { get; set; } = string.Empty;
    public string HighestThreatUserEmail { get; set; } = string.Empty;
    public int HighestThreatScore { get; set; }
    public string HighestThreatStatus { get; set; } = string.Empty;
    public string HighestSuspiciousDay { get; set; } = "N/A";
    public int HighestSuspiciousDayCount { get; set; }
}

/// <summary>
/// Module 16: Basic OOP calculator for role dashboards, security metrics, and CSV export
/// (PDF Page 11: live threat dashboard + CSV analytics report).
/// </summary>
public static class ThreatAnalyticsCalculator
{
    /// <summary>
    /// Returns the total count of failed authentication attempts recorded in dbo.LoginAttempts.
    /// </summary>
    public static int CountFailedLogins(DatabaseConnection? db)
    {
        if (db == null)
            return 0;

        try
        {
            using var conn = db.CreateAndOpenConnection();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "SELECT COUNT(*) FROM dbo.LoginAttempts WHERE Success = 0;";
            return Convert.ToInt32(cmd.ExecuteScalar() ?? 0);
        }
        catch
        {
            return 0;
        }
    }

    /// <summary>
    /// Finds the UTC date with the highest number of recorded threat events.
    /// </summary>
    public static (string ActivityDate, int EventCount) FindHighestSuspiciousDay(DatabaseConnection? db)
    {
        if (db == null)
            return ("N/A", 0);

        try
        {
            using var conn = db.CreateAndOpenConnection();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = @"
                SELECT TOP 1
                    CONVERT(VARCHAR(10), CreatedAt, 23) AS ActivityDate,
                    COUNT(*) AS EventCount
                FROM dbo.ThreatEvents
                GROUP BY CONVERT(VARCHAR(10), CreatedAt, 23)
                ORDER BY EventCount DESC, ActivityDate DESC;";

            using var reader = cmd.ExecuteReader();
            if (reader.Read())
            {
                string day = reader.IsDBNull(0) ? "N/A" : reader.GetString(0);
                int count = reader.GetInt32(1);
                return (day, count);
            }
        }
        catch
        {
            return ("N/A", 0);
        }

        return ("N/A", 0);
    }

    /// <summary>
    /// Formats the 4 dashboard security analytics metrics into a downloadable CSV summary.
    /// </summary>
    public static string BuildAnalyticsCsv(SecurityAnalyticsSummary? summary)
    {
        summary ??= new SecurityAnalyticsSummary();
        var sb = new StringBuilder();
        sb.AppendLine("Metric,Details,Value");
        sb.AppendLine($"FailedLogins,\"Total failed authentication attempts\",{summary.FailedLoginsCount}");
        sb.AppendLine($"LockedAccounts,\"Accounts currently in Locked status\",{summary.LockedAccountsCount}");
        sb.AppendLine($"HighestThreatUser,\"{EscapeCsv(summary.HighestThreatUserEmail)} ({EscapeCsv(summary.HighestThreatUserName)})\",{summary.HighestThreatScore}");
        sb.AppendLine($"PeakSuspiciousDay,\"{EscapeCsv(summary.HighestSuspiciousDay)}\",{summary.HighestSuspiciousDayCount}");
        return sb.ToString();
    }

    private static string EscapeCsv(string? value)
    {
        return (value ?? string.Empty).Replace("\"", "\"\"");
    }
}
