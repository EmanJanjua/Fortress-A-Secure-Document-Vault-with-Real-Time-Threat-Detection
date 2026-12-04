using Fortress.Core.Enums;
using Fortress.Core.Models.DTOs;

namespace Fortress.Core.Models.Domain.Users;

/// <summary>
/// System Owner. Seeded at installation, undeletable, un-lockable, override powers.
/// </summary>
public class SuperUser : User
{
    public SuperUser()
    {
        RoleId = (int)UserRole.SuperUser;
        IsSystemAccount = true;
    }

    public override DashboardViewModel GetDashboard() => new()
    {
        RoleTitle = "Super User Control Center",
        WelcomeMessage = $"Welcome System Owner, {FullName}. Full administrative and override rights active.",
        StatusBadge = "Root Administrator",
        ThreatScore = ThreatScore,
        ThreatLevel = GetThreatLevel().ToString(),
        QuickActions = new[] { "User Management", "Role Assignment (OTP)", "Lock / Unlock Accounts", "Global Overrides Log", "System Settings" },
        KeyMetrics = new[] { "All Vaults Active", "All Accounts Governed", "Override Auditing Enabled" },
        ShowThreatAlert = true,
        ShowAuditVerifier = true,
        ShowVaultManagement = true,
        ShowUploadControl = true
    };

    public override IReadOnlyList<string> GetAllowedMenus() => new[]
    {
        "Dashboard", "User Management", "Vault Oversight", "Live Threat Telemetry", "Audit Log & Chain Verification", "System Settings"
    };

    public override bool CanPerformSensitiveAction(string actionCode) => true;
}

/// <summary>
/// Security Administrator. Monitors security events, locks/unlocks users, reviews live threat dashboard.
/// Cannot modify or delete the Super User.
/// </summary>
public class SecurityAdmin : User
{
    public SecurityAdmin()
    {
        RoleId = (int)UserRole.SecurityAdmin;
    }

    public override DashboardViewModel GetDashboard() => new()
    {
        RoleTitle = "Security Operations Dashboard",
        WelcomeMessage = $"Security Analyst {FullName} active. Real-time threat surveillance engaged.",
        StatusBadge = "Security Operations",
        ThreatScore = ThreatScore,
        ThreatLevel = GetThreatLevel().ToString(),
        QuickActions = new[] { "Live Threat Dashboard", "Manage Account Locks", "Security Alerts Feed" },
        KeyMetrics = new[] { "Brute Force Surveillance", "Score Anomaly Detection" },
        ShowThreatAlert = true,
        ShowAuditVerifier = true,
        ShowVaultManagement = false,
        ShowUploadControl = false
    };

    public override IReadOnlyList<string> GetAllowedMenus() => new[]
    {
        "Dashboard", "Threat Telemetry", "Account Lockouts", "Audit Review"
    };

    public override bool CanPerformSensitiveAction(string actionCode) =>
        actionCode is "USER_LOCK" or "USER_UNLOCK" or "THREAT_VIEW";
}

/// <summary>
/// Vault Manager. Creates and manages vaults, configures classifications, assigns permissions.
/// </summary>
public class VaultManager : User
{
    public VaultManager()
    {
        RoleId = (int)UserRole.VaultManager;
    }

    public override DashboardViewModel GetDashboard() => new()
    {
        RoleTitle = "Vault Custodian Dashboard",
        WelcomeMessage = $"Vault Manager {FullName}. Manage secure containers and document policies.",
        StatusBadge = "Vault Custodian",
        ThreatScore = ThreatScore,
        ThreatLevel = GetThreatLevel().ToString(),
        QuickActions = new[] { "Create New Vault", "Configure Permissions", "Set Classification", "Upload Documents" },
        KeyMetrics = new[] { "Owned Vaults", "Active Classifications", "Document Access Grants" },
        ShowThreatAlert = false,
        ShowAuditVerifier = false,
        ShowVaultManagement = true,
        ShowUploadControl = true
    };

    public override IReadOnlyList<string> GetAllowedMenus() => new[]
    {
        "Dashboard", "My Vaults", "Create Vault", "Document Repository", "Access Delegation"
    };

    public override bool CanPerformSensitiveAction(string actionCode) =>
        actionCode is "VAULT_CREATE" or "VAULT_UPDATE";
}

/// <summary>
/// Regular Member. Uploads, downloads, and shares documents within permitted vaults.
/// </summary>
public class Member : User
{
    public Member()
    {
        RoleId = (int)UserRole.Member;
    }

    public override DashboardViewModel GetDashboard() => new()
    {
        RoleTitle = "Member Workspace",
        WelcomeMessage = $"Hello, {FullName}. Access your assigned document vaults and secure files.",
        StatusBadge = "Active Member",
        ThreatScore = ThreatScore,
        ThreatLevel = GetThreatLevel().ToString(),
        QuickActions = new[] { "Browse Accessible Files", "Upload Document", "Generate Share Link", "View My Activity" },
        KeyMetrics = new[] { "Authorized Vaults", "My Uploads", "Active Shared Links" },
        ShowThreatAlert = false,
        ShowAuditVerifier = false,
        ShowVaultManagement = false,
        ShowUploadControl = true
    };

    public override IReadOnlyList<string> GetAllowedMenus() => new[]
    {
        "Dashboard", "Accessible Vaults", "Upload Document", "My Shared Links", "My Activity"
    };
}

/// <summary>
/// Guest User. Accesses only explicitly shared documents; auto-expires.
/// </summary>
public class Guest : User
{
    public Guest()
    {
        RoleId = (int)UserRole.Guest;
    }

    public override DashboardViewModel GetDashboard() => new()
    {
        RoleTitle = "Guest Temporary Portal",
        WelcomeMessage = $"Welcome Guest {FullName}. You have limited, time-constrained access.",
        StatusBadge = "Temporary Guest",
        ThreatScore = ThreatScore,
        ThreatLevel = GetThreatLevel().ToString(),
        QuickActions = new[] { "View Shared File", "Download Permitted File" },
        KeyMetrics = new[] { $"Access Expires: {ExpiryDate?.ToString("yyyy-MM-dd HH:mm") ?? "N/A"}" },
        ShowThreatAlert = false,
        ShowAuditVerifier = false,
        ShowVaultManagement = false,
        ShowUploadControl = false
    };

    public override IReadOnlyList<string> GetAllowedMenus() => new[]
    {
        "Dashboard", "Shared Documents"
    };
}

/// <summary>
/// Auditor. Read-only compliance reviewer; verifies audit hash chain; strictly blocked from file contents.
/// </summary>
public class Auditor : User
{
    public Auditor()
    {
        RoleId = (int)UserRole.Auditor;
    }

    public override DashboardViewModel GetDashboard() => new()
    {
        RoleTitle = "Compliance & Audit Portal",
        WelcomeMessage = $"Auditor {FullName}. Independent compliance review and cryptographic chain verification.",
        StatusBadge = "Compliance Auditor",
        ThreatScore = ThreatScore,
        ThreatLevel = GetThreatLevel().ToString(),
        QuickActions = new[] { "Review Audit Trail", "Verify Hash Chain Integrity", "Security Telemetry Overview" },
        KeyMetrics = new[] { "Zero Document Exposure", "Deterministic Hash Verification" },
        ShowThreatAlert = true,
        ShowAuditVerifier = true,
        ShowVaultManagement = false,
        ShowUploadControl = false
    };

    public override IReadOnlyList<string> GetAllowedMenus() => new[]
    {
        "Dashboard", "Audit Trail", "Verify Hash Chain", "Threat Overview"
    };

    public override bool CanPerformSensitiveAction(string actionCode) =>
        actionCode is "AUDIT_VIEW" or "AUDIT_VERIFY";
}
