using System.Security.Cryptography;
using System.Text;

namespace Fortress.Core.Helpers;

/// <summary>
/// Cryptographic security helper providing:
/// 1. PBKDF2 password hashing with cryptographically secure salts.
/// 2. Constant-time byte comparison (anti-timing attacks).
/// 3. Secure 6-digit OTP generation using RandomNumberGenerator.
/// 4. SHA-256 hashing for files, tokens, and audit hash-chain entries.
/// </summary>
public static class CryptoHelper
{
    private const int Pbkdf2Iterations = 100000;
    private const int HashByteSize = 64; // 512-bit
    private const int SaltByteSize = 32; // 256-bit

    /// <summary>
    /// Generates a cryptographically strong random salt.
    /// </summary>
    public static byte[] GenerateSalt(int length = SaltByteSize)
    {
        byte[] salt = new byte[length];
        RandomNumberGenerator.Fill(salt);
        return salt;
    }

    /// <summary>
    /// Hashes a password using PBKDF2-HMAC-SHA512 with 100,000 iterations.
    /// </summary>
    public static byte[] HashPassword(string password, byte[] salt)
    {
        if (string.IsNullOrEmpty(password))
            throw new ArgumentException("Password cannot be null or empty.", nameof(password));

        using var pbkdf2 = new Rfc2898DeriveBytes(password, salt, Pbkdf2Iterations, HashAlgorithmName.SHA512);
        return pbkdf2.GetBytes(HashByteSize);
    }

    /// <summary>
    /// Verifies a password against an existing PBKDF2 hash using constant-time comparison.
    /// </summary>
    public static bool VerifyPassword(string password, byte[] storedHash, byte[] storedSalt)
    {
        if (string.IsNullOrEmpty(password) || storedHash == null || storedSalt == null)
            return false;

        byte[] computedHash = HashPassword(password, storedSalt);
        return CryptographicOperations.FixedTimeEquals(computedHash, storedHash);
    }

    /// <summary>
    /// Generates a cryptographically secure 6-digit OTP string ("000000" to "999999").
    /// </summary>
    public static string GenerateSecureOtp()
    {
        int code = RandomNumberGenerator.GetInt32(100000, 1000000);
        return code.ToString("D6");
    }

    /// <summary>
    /// Computes SHA-256 hash with salt for OTP codes.
    /// </summary>
    public static byte[] HashOtp(string otpCode, byte[] salt)
    {
        using var sha256 = SHA256.Create();
        byte[] codeBytes = Encoding.UTF8.GetBytes(otpCode);
        byte[] combined = new byte[codeBytes.Length + salt.Length];
        Buffer.BlockCopy(codeBytes, 0, combined, 0, codeBytes.Length);
        Buffer.BlockCopy(salt, 0, combined, codeBytes.Length, salt.Length);
        return sha256.ComputeHash(combined);
    }

    /// <summary>
    /// Computes SHA-256 hash of a stream (used for file integrity verification).
    /// </summary>
    public static byte[] ComputeSha256(Stream stream)
    {
        using var sha256 = SHA256.Create();
        return sha256.ComputeHash(stream);
    }

    /// <summary>
    /// Computes SHA-256 hash of a byte array or string.
    /// </summary>
    public static byte[] ComputeSha256(byte[] data)
    {
        using var sha256 = SHA256.Create();
        return sha256.ComputeHash(data);
    }

    /// <summary>
    /// Computes SHA-256 hash of a UTF-8 text string.
    /// </summary>
    public static byte[] ComputeSha256(string text)
    {
        return ComputeSha256(Encoding.UTF8.GetBytes(text));
    }

    /// <summary>
    /// Generates a high-entropy random URL-safe sharing token.
    /// </summary>
    public static string GenerateSharingToken()
    {
        byte[] randomBytes = new byte[32];
        RandomNumberGenerator.Fill(randomBytes);
        return Convert.ToHexString(randomBytes).ToLowerInvariant();
    }

    /// <summary>
    /// Formats a byte array as a hex string.
    /// </summary>
    public static string ToHexString(byte[]? bytes)
    {
        if (bytes == null || bytes.Length == 0) return string.Empty;
        return Convert.ToHexString(bytes).ToUpperInvariant();
    }

    /// <summary>
    /// Compares two byte arrays using constant-time comparison to prevent timing leaks.
    /// </summary>
    public static bool ConstantTimeEquals(byte[]? a, byte[]? b)
    {
        if (a == null || b == null) return a == b;
        return CryptographicOperations.FixedTimeEquals(a, b);
    }
}
