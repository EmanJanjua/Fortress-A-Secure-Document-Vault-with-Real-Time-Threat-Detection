namespace Fortress.Shared.Exceptions;

/// <summary>
/// Base exception for all Fortress security and domain exceptions.
/// </summary>
public class FortressException : Exception
{
    public FortressException(string message) : base(message) { }
    public FortressException(string message, Exception innerException) : base(message, innerException) { }
}
