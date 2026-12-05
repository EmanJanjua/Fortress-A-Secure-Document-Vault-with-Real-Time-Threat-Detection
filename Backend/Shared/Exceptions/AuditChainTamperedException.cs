namespace Fortress.Shared.Exceptions;

public class AuditChainTamperedException : FortressException
{
    public long TamperedLogId { get; }

    public AuditChainTamperedException(string message, long tamperedLogId = 0)
        : base(message)
    {
        TamperedLogId = tamperedLogId;
    }
}
