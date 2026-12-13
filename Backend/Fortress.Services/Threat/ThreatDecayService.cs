using Fortress.Shared.Contracts;
using Fortress.Shared.Models;
using Fortress.Modules.Module01_UserRoleManagement;
using Fortress.Shared.Enums;
using Fortress.Core.Interfaces;
using Fortress.Shared.Database;
using Microsoft.Data.SqlClient;
using System.Data;

namespace Fortress.Services.Threat;

/// <summary>
/// Threat Decay Background Service.
/// Implements automatic score decay (-5 points per clean interval down to 0)
/// for non-locked, non-system accounts with no recent threat violations.
/// </summary>
public class ThreatDecayService : IDisposable
{
    private readonly DatabaseConnection _db;
    private readonly IAuditLogger _auditLogger;
    private readonly System.Threading.Timer? _timer;
    private readonly bool _autoStart;

    public ThreatDecayService(
        DatabaseConnection db,
        IAuditLogger auditLogger,
        bool autoStart = false,
        TimeSpan? interval = null)
    {
        _db = db ?? throw new ArgumentNullException(nameof(db));
        _auditLogger = auditLogger ?? throw new ArgumentNullException(nameof(auditLogger));
        _autoStart = autoStart;

        if (_autoStart)
        {
            var period = interval ?? TimeSpan.FromMinutes(30);
            _timer = new System.Threading.Timer(
                _ => DecayAllEligibleUsers(),
                null,
                period,
                period);
        }
    }

    /// <summary>
    /// Executes the decay procedure for all eligible users in the database.
    /// </summary>
    /// <param name="decayPoints">Points to reduce (default: 5)</param>
    /// <param name="cleanWindowMinutes">Minimum minutes of clean activity without threat events (default: 60)</param>
    /// <returns>Number of user accounts whose threat scores were decayed</returns>
    public int DecayAllEligibleUsers(int decayPoints = 5, int cleanWindowMinutes = 60)
    {
        using var conn = _db.CreateAndOpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "dbo.sp_DecayThreatScores";
        cmd.CommandType = CommandType.StoredProcedure;

        cmd.Parameters.AddWithValue("@DecayPoints", decayPoints);
        cmd.Parameters.AddWithValue("@CleanIntervalMinutes", cleanWindowMinutes);

        var outParam = new SqlParameter("@DecayedCount", SqlDbType.Int)
        {
            Direction = ParameterDirection.Output
        };
        cmd.Parameters.Add(outParam);

        cmd.ExecuteNonQuery();

        int decayedCount = outParam.Value != null && outParam.Value != DBNull.Value
            ? (int)outParam.Value
            : 0;

        if (decayedCount > 0)
        {
            _auditLogger.Log(
                null,
                "THREAT_BATCH_DECAY",
                $"Decayed {decayedCount} accounts by {decayPoints} points",
                AuditResult.Allowed,
                "ThreatDecayWorker",
                isOverride: false);
        }

        return decayedCount;
    }

    public void Dispose()
    {
        _timer?.Dispose();
        GC.SuppressFinalize(this);
    }
}
