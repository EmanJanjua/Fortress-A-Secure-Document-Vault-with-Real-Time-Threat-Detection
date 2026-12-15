using Fortress.Shared.Utilities;

namespace Fortress.Modules.Module09_SecureFileSharing;

/// <summary>
/// Basic OOP token pair generated when creating a temporary share link:
/// RawToken is returned once to the caller, while TokenHash is stored in dbo.ShareLinks.
/// </summary>
public class GeneratedShareToken
{
    public string RawToken { get; set; } = string.Empty;
    public byte[] TokenHash { get; set; } = Array.Empty<byte>();
}

/// <summary>
/// Module 09: Basic OOP validator and token helper for Secure File Sharing
/// (PDF Page 7: Share link expires by time or after max views are completed).
/// </summary>
public static class ShareLinkRules
{
    public static void ValidateCreateParameters(int durationMinutes, int maxViews)
    {
        if (durationMinutes <= 0 || durationMinutes > 60 * 24 * 30)
            throw new ArgumentException("DurationMinutes must be between 1 minute and 30 days.", nameof(durationMinutes));

        if (maxViews <= 0 || maxViews > 1000)
            throw new ArgumentException("MaxViews must be between 1 and 1000.", nameof(maxViews));
    }

    public static GeneratedShareToken GenerateTokenPair()
    {
        string rawToken = CryptoHelper.GenerateSharingToken();
        byte[] tokenHash = CryptoHelper.ComputeSha256(rawToken);
        return new GeneratedShareToken
        {
            RawToken = rawToken,
            TokenHash = tokenHash
        };
    }

    public static string GetStatusLabel(bool isRevoked, DateTime expiresAtUtc, int viewsUsed, int maxViews)
    {
        if (isRevoked) return "Revoked";
        if (expiresAtUtc <= DateTime.UtcNow) return "Expired";
        if (viewsUsed >= maxViews) return "Exhausted";
        return "Active";
    }
}
