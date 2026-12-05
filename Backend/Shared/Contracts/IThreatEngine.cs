using Fortress.Shared.Enums;

namespace Fortress.Shared.Contracts;

public interface IThreatEngine
{
    void RecordEvent(int userId, string eventType, string? description = null);
    int CalculateThreatScore(int userId);
    void ApplyDecay(int userId, int points = 5);
    ThreatLevel GetThreatLevel(int threatScore);
}
