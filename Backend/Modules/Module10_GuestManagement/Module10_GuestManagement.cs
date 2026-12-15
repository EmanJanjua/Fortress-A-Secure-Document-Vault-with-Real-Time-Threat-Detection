using Fortress.Shared.Database;
using Fortress.Shared.Enums;

namespace Fortress.Modules.Module10_GuestManagement;

/// <summary>
/// Module 10: Basic OOP lifecycle manager for Guest accounts
/// (PDF Page 3 #14 & Page 7: Guest accounts automatically expire at their ExpiryDate).
/// </summary>
public static class GuestExpiryManager
{
    public static DateTime CalculateExpiryDate(DateTime utcNow, int durationMinutes)
    {
        if (durationMinutes <= 0)
            durationMinutes = 60;

        return utcNow.AddMinutes(durationMinutes);
    }

    public static bool IsGuestAccountExpired(int roleId, DateTime? expiryDateUtc)
    {
        if (roleId != (int)UserRole.Guest)
            return false;

        return expiryDateUtc.HasValue && expiryDateUtc.Value <= DateTime.UtcNow;
    }

    /// <summary>
    /// Simple parameterized SQL UPDATE marking overdue Active Guest accounts as Expired.
    /// </summary>
    public static int ExpireOverdueGuests(DatabaseConnection? db)
    {
        if (db == null)
            return 0;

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
            return cmd.ExecuteNonQuery();
        }
        catch
        {
            return 0;
        }
    }
}
