namespace Fortress.Core.Models.DTOs;

public class DashboardViewModel
{
    public string RoleTitle { get; set; } = string.Empty;
    public string WelcomeMessage { get; set; } = string.Empty;
    public string StatusBadge { get; set; } = string.Empty;
    public int ThreatScore { get; set; }
    public string ThreatLevel { get; set; } = "Normal";
    public IReadOnlyList<string> QuickActions { get; set; } = Array.Empty<string>();
    public IReadOnlyList<string> KeyMetrics { get; set; } = Array.Empty<string>();
    public bool ShowThreatAlert { get; set; }
    public bool ShowAuditVerifier { get; set; }
    public bool ShowVaultManagement { get; set; }
    public bool ShowUploadControl { get; set; }
}
