namespace Fortress.Shared.Exceptions;

public class OtpExpiredException : FortressException
{
    public OtpExpiredException(string message = "The provided OTP has expired. Please request a new code.")
        : base(message) { }
}
