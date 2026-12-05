namespace Fortress.Shared.Exceptions;

public class AccessDeniedException : FortressException
{
    public string RequiredPermission { get; }
    public string? Resource { get; }

    public AccessDeniedException(string message, string requiredPermission = "", string? resource = null)
        : base(message)
    {
        RequiredPermission = requiredPermission;
        Resource = resource;
    }
}
