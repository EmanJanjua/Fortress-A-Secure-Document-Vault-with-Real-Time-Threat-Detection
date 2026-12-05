namespace Fortress.Shared.Contracts;

public interface IAuditVerifier
{
    (bool IsValid, long? TamperedLogId, string Message) VerifyChain();
}
