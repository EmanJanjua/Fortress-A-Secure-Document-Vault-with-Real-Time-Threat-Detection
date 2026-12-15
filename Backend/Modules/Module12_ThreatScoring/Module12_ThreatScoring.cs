using Fortress.Shared.Constants;
using Fortress.Shared.Enums;

namespace Fortress.Modules.Module12_ThreatScoring;

/// <summary>
/// Module 12: Basic OOP rules for Threat Score calculation, threshold classification,
/// and automatic account lock decisions (PDF Pages 1 &amp; 8: auto-lock at 70, idle score decay).
/// </summary>
public static class ThreatScorePolicy
{
    public static int AddPoints(int currentScore, int addedPoints)
    {
        int total = currentScore + addedPoints;
        if (total < 0) return 0;
        if (total > 100) return 100;
        return total;
    }

    public static int ReducePoints(int currentScore, int decayPoints)
    {
        int reduced = currentScore - decayPoints;
        return reduced < 0 ? 0 : reduced;
    }

    public static ThreatLevel GetThreatLevel(int threatScore)
    {
        if (threatScore >= SecurityDefaults.CriticalThreatLimit)
            return ThreatLevel.Critical;

        if (threatScore >= SecurityDefaults.SuspiciousThreatLimit)
            return ThreatLevel.Suspicious;

        return ThreatLevel.Normal;
    }

    public static bool ShouldAutoLock(int newScore, bool isSystemAccount, bool alreadyLocked)
    {
        return newScore >= SecurityDefaults.CriticalThreatLimit && !isSystemAccount && !alreadyLocked;
    }
}
