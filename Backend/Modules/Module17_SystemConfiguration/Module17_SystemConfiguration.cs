namespace Fortress.Modules.Module17_SystemConfiguration;

/// <summary>
/// Basic OOP policy validator and parser for SystemSettings entries
/// (PDF Page 13: OTP timeouts, attempt limits, cooldowns, threat limits, and share link defaults).
/// </summary>
public static class SystemConfigurationPolicy
{
    public static int ParsePositiveInt(string? rawValue, int fallback)
    {
        if (int.TryParse(rawValue?.Trim(), out int parsed) && parsed > 0)
            return parsed;

        return fallback;
    }

    public static int ValidateSettingValue(string key, string? value)
    {
        if (string.IsNullOrWhiteSpace(key))
            throw new ArgumentException("Setting key cannot be empty.", nameof(key));

        if (string.IsNullOrWhiteSpace(value))
            throw new ArgumentException("Setting value cannot be empty.", nameof(value));

        if (!int.TryParse(value.Trim(), out int numericValue) || numericValue <= 0)
            throw new ArgumentException("Setting value must be a positive whole number.", nameof(value));

        if (key.Equals("THREAT_CRITICAL_LIMIT", StringComparison.OrdinalIgnoreCase) && numericValue > 100)
            throw new ArgumentException("THREAT_CRITICAL_LIMIT cannot exceed 100.", nameof(value));

        return numericValue;
    }
}
