using Fortress.Shared.Models;

namespace Fortress.Shared.Contracts;

public interface IAuditVerifier
{
    (bool IsValid, long? TamperedLogId, string Message) VerifyChain();

    /// <summary>
    /// Walks the complete AuditLog history chronologically and reports total checked entries,
    /// all broken LogIds, and a canonical status string.
    /// </summary>
    AuditChainVerificationReport VerifyChainDetailed();
}
