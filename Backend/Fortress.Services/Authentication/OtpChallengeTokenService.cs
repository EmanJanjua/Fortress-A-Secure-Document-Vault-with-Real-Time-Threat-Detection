using System.Security.Cryptography;
using System.Text;
using Fortress.Shared.Enums;
using Microsoft.Extensions.Configuration;

namespace Fortress.Services.Authentication;

/// <summary>
/// Issues and validates short-lived HMAC-SHA256 challenge tokens after password verification
/// so anonymous callers cannot trigger LOGIN OTP resends without passing Step 1 authentication.
/// </summary>
public sealed class OtpChallengeTokenService
{
    private readonly byte[] _hmacKey;

    public OtpChallengeTokenService(IConfiguration? configuration = null)
    {
        string? configured = configuration?["Security:OtpChallengeSecret"];
        _hmacKey = !string.IsNullOrWhiteSpace(configured)
            ? SHA256.HashData(Encoding.UTF8.GetBytes(configured))
            : RandomNumberGenerator.GetBytes(32);
    }

    public string IssueToken(int userId, OtpPurpose purpose, TimeSpan? ttl = null)
    {
        long expiresUnix = DateTimeOffset.UtcNow.Add(ttl ?? TimeSpan.FromMinutes(10)).ToUnixTimeSeconds();
        string payload = $"{userId}|{purpose}|{expiresUnix}";
        byte[] sig = HMACSHA256.HashData(_hmacKey, Encoding.UTF8.GetBytes(payload));
        string payloadB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(payload));
        string sigB64 = Convert.ToBase64String(sig);
        return $"{payloadB64}.{sigB64}";
    }

    public bool ValidateToken(string? token, int expectedUserId, OtpPurpose expectedPurpose)
    {
        if (string.IsNullOrWhiteSpace(token)) return false;

        string[] parts = token.Split('.', 2);
        if (parts.Length != 2) return false;

        try
        {
            byte[] payloadBytes = Convert.FromBase64String(parts[0]);
            byte[] providedSig = Convert.FromBase64String(parts[1]);
            string payload = Encoding.UTF8.GetString(payloadBytes);

            byte[] expectedSig = HMACSHA256.HashData(_hmacKey, payloadBytes);
            if (!CryptographicOperations.FixedTimeEquals(providedSig, expectedSig))
                return false;

            string[] fields = payload.Split('|');
            if (fields.Length != 3) return false;
            if (!int.TryParse(fields[0], out int userId) || userId != expectedUserId) return false;
            if (!Enum.TryParse<OtpPurpose>(fields[1], out var purpose) || purpose != expectedPurpose) return false;
            if (!long.TryParse(fields[2], out long expiresUnix)) return false;

            return DateTimeOffset.UtcNow.ToUnixTimeSeconds() <= expiresUnix;
        }
        catch
        {
            return false;
        }
    }
}
