using Fortress.Shared.Enums;
using Fortress.Shared.Utilities;

namespace Fortress.Modules.Module14_AuditHashChain;

/// <summary>
/// Basic OOP result object returned after walking and verifying the AuditLog hash chain
/// (PDF Page 10: "Chain intact" or "Tampering detected at entry no. X").
/// </summary>
public class HashChainVerificationResult
{
    public bool IsValid { get; set; }
    public long? TamperedLogId { get; set; }
    public int TotalChecked { get; set; }
    public string Message { get; set; } = string.Empty;
}

/// <summary>
/// Module 14: Basic OOP calculator for tamper-evident SHA-256 hash chaining
/// (PrevHash + canonical entry fields -> EntryHash).
/// </summary>
public static class AuditHashChainCalculator
{
    public const int MaxActionLength = 100;
    public const int MaxResourceLength = 250;
    public const int MaxIpOrDeviceLength = 150;

    /// <summary>
    /// 32-byte all-zero anchor used as PrevHash for the first entry in the audit chain.
    /// </summary>
    public static readonly byte[] GenesisPrevHash = new byte[32];

    /// <summary>
    /// Normalizes and bounds text fields to match dbo.AuditLog column lengths BEFORE hashing,
    /// preventing SQL Server silent truncation from invalidating EntryHash on read-back.
    /// </summary>
    public static string? NormalizeField(string? value, int maxLength, string? fallback = null)
    {
        if (string.IsNullOrWhiteSpace(value))
            return fallback;

        string trimmed = value.Trim();
        return trimmed.Length <= maxLength ? trimmed : trimmed[..maxLength];
    }

    /// <summary>
    /// Computes the canonical SHA-256 entry hash linking this audit record to the previous hash.
    /// </summary>
    public static byte[] ComputeEntryHash(
        DateTime timestampUtc,
        int? userId,
        string action,
        string? resource,
        AuditResult result,
        string? ipOrDevice,
        bool isOverride,
        byte[] prevHash)
    {
        DateTime utc = timestampUtc.Kind == DateTimeKind.Utc
            ? timestampUtc
            : DateTime.SpecifyKind(timestampUtc, DateTimeKind.Utc);

        string userPart = userId.HasValue ? userId.Value.ToString() : "NULL";
        string overridePart = isOverride ? "1" : "0";
        string prevHex = Convert.ToHexString(prevHash ?? GenesisPrevHash);
        string safeAction = NormalizeField(action, MaxActionLength, "UNKNOWN_ACTION") ?? "UNKNOWN_ACTION";
        string safeResource = NormalizeField(resource, MaxResourceLength) ?? string.Empty;
        string safeIp = NormalizeField(ipOrDevice, MaxIpOrDeviceLength) ?? string.Empty;

        string canonical = string.Join(
            "|",
            utc.ToString("o"),
            userPart,
            safeAction,
            safeResource,
            result.ToString(),
            safeIp,
            overridePart,
            prevHex);

        return CryptoHelper.ComputeSha256(canonical);
    }

    /// <summary>
    /// Compares two 32-byte SHA-256 hashes in constant time.
    /// </summary>
    public static bool HashesMatch(byte[]? leftHash, byte[]? rightHash)
    {
        if (leftHash == null || rightHash == null || leftHash.Length != 32 || rightHash.Length != 32)
            return false;

        return CryptoHelper.ConstantTimeEquals(leftHash, rightHash);
    }
}
