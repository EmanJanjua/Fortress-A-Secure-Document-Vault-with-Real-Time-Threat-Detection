using Fortress.Shared.Contracts;
using Fortress.Shared.Models;
using Fortress.Modules.Module01_UserRoleManagement;
using Fortress.Core.Interfaces;
using Fortress.Shared.Database;
using Fortress.Services.Threat;

namespace Fortress.Api.Services;

/// <summary>
/// ASP.NET Core hosted background worker invoking ThreatDecayService periodically (-5 pts per 60m clean window).
/// </summary>
public class ThreatDecayHostedService : BackgroundService
{
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly ILogger<ThreatDecayHostedService> _logger;

    public ThreatDecayHostedService(IServiceScopeFactory scopeFactory, ILogger<ThreatDecayHostedService> logger)
    {
        _scopeFactory = scopeFactory;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromMinutes(30));
        while (!stoppingToken.IsCancellationRequested && await timer.WaitForNextTickAsync(stoppingToken))
        {
            try
            {
                using var scope = _scopeFactory.CreateScope();
                var db = scope.ServiceProvider.GetRequiredService<DatabaseConnection>();
                var auditLogger = scope.ServiceProvider.GetRequiredService<IAuditLogger>();

                // Mark overdue Guest accounts as Expired automatically
                ExpireOverdueGuests(db);

                using var decay = new ThreatDecayService(db, auditLogger, autoStart: false);
                int count = decay.DecayAllEligibleUsers(5, 60);
                if (count > 0)
                    _logger.LogInformation("ThreatDecayHostedService decayed {Count} eligible accounts.", count);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "ThreatDecayHostedService cycle skipped due to error.");
            }
        }
    }

    private static void ExpireOverdueGuests(DatabaseConnection db)
    {
        try
        {
            using var conn = db.CreateAndOpenConnection();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = @"
                UPDATE dbo.Users
                SET Status = 'Expired',
                    UpdatedAt = SYSUTCDATETIME()
                WHERE RoleId = 5
                  AND Status = 'Active'
                  AND ExpiryDate IS NOT NULL
                  AND ExpiryDate <= SYSUTCDATETIME();";
            cmd.ExecuteNonQuery();
        }
        catch { }
    }
}
