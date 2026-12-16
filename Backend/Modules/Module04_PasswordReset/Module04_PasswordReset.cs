using Fortress.Shared.Constants;
using Fortress.Shared.Utilities;

namespace Fortress.Modules.Module04_PasswordReset;

/// <summary>
/// Basic OOP model carrying newly derived password hash bytes and random salt.
/// </summary>
public class PasswordCredentialPair
{
    public byte[] PasswordHash { get; set; } = Array.Empty<byte>();
    public byte[] Salt { get; set; } = Array.Empty<byte>();
}

/// <summary>
/// Module 04: Basic OOP service rules for self-service Password Reset
/// (PDF Authentication Operation #4: validate new password and generate fresh PBKDF2 hash + salt).
/// </summary>
public static class PasswordResetHelper
{
    public static void ValidateNewPassword(string newPassword)
    {
        if (string.IsNullOrWhiteSpace(newPassword) || newPassword.Length < SecurityDefaults.MinimumPasswordLength)
        {
            throw new ArgumentException(
                $"New password must be at least {SecurityDefaults.MinimumPasswordLength} characters long.",
                nameof(newPassword));
        }
    }

    public static PasswordCredentialPair CreateSaltedCredentials(string newPassword)
    {
        ValidateNewPassword(newPassword);

        byte[] newSalt = CryptoHelper.GenerateSalt(32);
        byte[] newHash = CryptoHelper.HashPassword(newPassword, newSalt);

        return new PasswordCredentialPair
        {
            PasswordHash = newHash,
            Salt = newSalt
        };
    }
}
