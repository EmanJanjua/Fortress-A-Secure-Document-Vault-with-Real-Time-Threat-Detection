using Fortress.Shared.Enums;

namespace Fortress.Modules.Module13_AuditLogging;

/// <summary>
/// Basic OOP record used for formatting audit log rows and CSV exports.
/// </summary>
public class AuditExportRow
{
    public long LogId { get; set; }
    public DateTime TimestampUtc { get; set; }
    public string PerformerEmail { get; set; } = string.Empty;
    public string Action { get; set; } = string.Empty;
    public string Resource { get; set; } = string.Empty;
    public string Result { get; set; } = string.Empty;
    public bool IsOverride { get; set; }
    public string EntryHashHex { get; set; } = string.Empty;
}

/// <summary>
/// Module 13: Basic OOP formatting and CSV export helpers for the Audit Log
/// (PDF Page 9: User | Activity | Result record book).
/// </summary>
public static class AuditLogHelper
{
    public static string NormalizeAction(string action)
    {
        return string.IsNullOrWhiteSpace(action) ? "UNKNOWN_ACTION" : action.Trim();
    }

    public static bool IsActionAllowed(AuditResult result)
    {
        return result == AuditResult.Allowed;
    }

    public static string BuildCsv(IReadOnlyList<AuditExportRow> rows)
    {
        var sb = new System.Text.StringBuilder();
        sb.AppendLine("LogId,TimestampUtc,PerformerEmail,Action,Resource,Result,IsOverride,EntryHash");

        if (rows == null)
            return sb.ToString();

        foreach (AuditExportRow row in rows)
        {
            string safeResource = (row.Resource ?? string.Empty).Replace("\"", "\"\"");
            string safeEmail = (row.PerformerEmail ?? string.Empty).Replace("\"", "\"\"");
            sb.AppendLine($"{row.LogId},\"{row.TimestampUtc:O}\",\"{safeEmail}\",\"{row.Action}\",\"{safeResource}\",{row.Result},{row.IsOverride},{row.EntryHashHex}");
        }

        return sb.ToString();
    }
}
