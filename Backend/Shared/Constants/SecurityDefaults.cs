namespace Fortress.Shared.Constants;

/// <summary>
/// Locked security policy defaults (aligned with SystemSettings seeds).
/// </summary>
public static class SecurityDefaults
{
    public const int SuspiciousThreatLimit = 40;
    public const int CriticalThreatLimit = 70;
    public const int MaxFailedLoginAttempts = 5;
    public const int FailedLoginCooldownMinutes = 15;
    public const int TopSecretStepUpMinutes = 10;
    public const int MinimumPasswordLength = 8;
    public const string CurrentUserItemKey = "Fortress.CurrentUser";
    public const string CurrentSessionItemKey = "Fortress.CurrentSession";
}
