namespace Fortress.Shared.Exceptions;

public class FileValidationException : FortressException
{
    public string FileName { get; }

    public FileValidationException(string message, string fileName = "")
        : base(message)
    {
        FileName = fileName;
    }
}
