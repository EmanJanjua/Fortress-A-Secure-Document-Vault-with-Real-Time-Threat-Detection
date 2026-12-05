namespace Fortress.Shared.Exceptions;

public class OtpInvalidException : FortressException
{
    public int AttemptsRemaining { get; }

    public OtpInvalidException(string message, int attemptsRemaining = 0)
        : base(message)
    {
        AttemptsRemaining = attemptsRemaining;
    }
}
