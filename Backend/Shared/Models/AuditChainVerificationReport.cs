namespace Fortress.Shared.Models;

/// <summary>
/// Detailed verification summary returned by IAuditVerifier after scanning the entire AuditLog hash chain.
/// </summary>
public class AuditChainVerificationReport
{
    /// <summary>
    /// One of: "ChainIntact", "TamperingDetected", "VerificationFailed", or "VerificationCouldNotBeCompleted".
    /// </summary>
    public string Status { get; set; } = "VerificationCouldNotBeCompleted";
    public bool IsValid { get; set; }
    public long? TamperedLogId { get; set; }
    public int TotalChecked { get; set; }
    public int BrokenCount { get; set; }
    public IReadOnlyList<long> BrokenLogIds { get; set; } = Array.Empty<long>();
    public string Message { get; set; } = string.Empty;
}
