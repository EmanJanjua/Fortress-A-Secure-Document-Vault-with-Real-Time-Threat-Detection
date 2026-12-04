namespace Fortress.Core.Enums;

public enum UserRole
{
    SuperUser = 1,
    SecurityAdmin = 2,
    VaultManager = 3,
    Member = 4,
    Guest = 5,
    Auditor = 6
}

public enum AccountStatus
{
    PendingVerification,
    Active,
    Locked,
    Frozen,
    Expired,
    Disabled
}

public enum VaultClassification
{
    Normal,
    Confidential,
    TopSecret
}

public enum OtpPurpose
{
    REGISTER,
    LOGIN,
    RESET,
    SENSITIVE_ACTION
}

public enum FileStatus
{
    Active,
    Quarantined,
    Deleted
}

public enum ThreatLevel
{
    Normal,     // 0 - 39
    Suspicious, // 40 - 69
    Critical    // 70 - 100
}

public enum AuditResult
{
    Allowed,
    Denied
}
