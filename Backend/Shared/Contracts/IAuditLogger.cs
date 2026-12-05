using Fortress.Shared.Enums;

namespace Fortress.Shared.Contracts;

public interface IAuditLogger
{
    void Log(int? userId, string action, string? resource, AuditResult result, string? ipOrDevice = null, bool isOverride = false);
}
