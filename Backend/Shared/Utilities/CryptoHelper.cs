using System.Security.Cryptography;
using System.Text;

namespace Fortress.Shared.Utilities;

/// <summary>
/// Cryptographic security helper for PBKDF2 password hashing, CSPRNG OTPs, SHA-256 integrity, and constant-time equality.
/// </summary>
public static class CryptoHelper
{
    private const int Pbkdf2Iterations = 100000;
    private const int HashByteSize = 64;
    private const int SaltByteSize = 32;

    public static byte[] GenerateSalt(int length = SaltByteSize)
    {
        byte[] salt = new byte[length];
        RandomNumberGenerator.Fill(salt);
        return salt;
    }

    public static byte[] HashPassword(string password, byte[] salt)
    {
        if (string.IsNullOrEmpty(password))
            throw new ArgumentException("Password cannot be null or empty.", nameof(password));

        using var pbkdf2 = new Rfc2898DeriveBytes(password, salt, Pbkdf2Iterations, HashAlgorithmName.SHA512);
        return pbkdf2.GetBytes(HashByteSize);
    }

    public static bool VerifyPassword(string password, byte[] storedHash, byte[] storedSalt)
    {
        if (string.IsNullOrEmpty(password)
            || storedHash == null
            || storedSalt == null
            || storedHash.Length != HashByteSize
            || storedSalt.Length != SaltByteSize)
            return false;

        byte[] computedHash = HashPassword(password, storedSalt);
        return CryptographicOperations.FixedTimeEquals(computedHash, storedHash);
    }

    public static string GenerateSecureOtp()
    {
        int code = RandomNumberGenerator.GetInt32(100000, 1000000);
        return code.ToString("D6");
    }

    public static byte[] HashOtp(string otpCode, byte[] salt)
    {
        using var sha256 = SHA256.Create();
        byte[] codeBytes = Encoding.UTF8.GetBytes(otpCode);
        byte[] combined = new byte[codeBytes.Length + salt.Length];
        Buffer.BlockCopy(codeBytes, 0, combined, 0, codeBytes.Length);
        Buffer.BlockCopy(salt, 0, combined, codeBytes.Length, salt.Length);
        return sha256.ComputeHash(combined);
    }

    public static byte[] ComputeSha256(Stream stream)
    {
        using var sha256 = SHA256.Create();
        return sha256.ComputeHash(stream);
    }

    public static byte[] ComputeSha256(byte[] data)
    {
        using var sha256 = SHA256.Create();
        return sha256.ComputeHash(data);
    }

    public static byte[] ComputeSha256(string text) => ComputeSha256(Encoding.UTF8.GetBytes(text));

    public static string GenerateSharingToken()
    {
        byte[] randomBytes = new byte[32];
        RandomNumberGenerator.Fill(randomBytes);
        return Convert.ToHexString(randomBytes).ToLowerInvariant();
    }

    public static string ToHexString(byte[]? bytes)
    {
        if (bytes == null || bytes.Length == 0) return string.Empty;
        return Convert.ToHexString(bytes).ToUpperInvariant();
    }

    public static bool ConstantTimeEquals(byte[]? a, byte[]? b)
    {
        if (a == null || b == null) return a == b;
        return CryptographicOperations.FixedTimeEquals(a, b);
    }
}
