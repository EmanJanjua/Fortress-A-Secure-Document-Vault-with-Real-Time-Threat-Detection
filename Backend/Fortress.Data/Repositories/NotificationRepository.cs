using Fortress.Shared.Contracts;
using Fortress.Shared.Models;
using Fortress.Modules.Module01_UserRoleManagement;
using Fortress.Core.Interfaces;
using Fortress.Core.Models.Domain;
using Fortress.Shared.Database;
using Microsoft.Data.SqlClient;
using System.Data;

namespace Fortress.Data.Repositories;

/// <summary>
/// ADO.NET repository for dbo.EmailNotifications outbox & alert history.
/// </summary>
public class NotificationRepository : BaseRepository, INotificationRepository
{
    public NotificationRepository(DatabaseConnection db) : base(db) { }

    public int Insert(EmailNotification n)
    {
        const string sql = @"
            INSERT INTO dbo.EmailNotifications (UserId, Email, NotificationType, Subject, Status, CreatedAt, SentAt, ErrorMessage)
            VALUES (@UserId, @Email, @Type, @Subject, @Status, SYSUTCDATETIME(), @SentAt, @ErrorMessage);
            SELECT CAST(SCOPE_IDENTITY() AS INT);";

        var p = new[]
        {
            new SqlParameter("@UserId", SqlDbType.Int) { Value = (object?)n.UserId ?? DBNull.Value },
            new SqlParameter("@Email", SqlDbType.NVarChar, 254) { Value = n.Email },
            new SqlParameter("@Type", SqlDbType.NVarChar, 50) { Value = n.NotificationType },
            new SqlParameter("@Subject", SqlDbType.NVarChar, 200) { Value = (object?)n.Subject ?? DBNull.Value },
            new SqlParameter("@Status", SqlDbType.NVarChar, 20) { Value = n.Status },
            new SqlParameter("@SentAt", SqlDbType.DateTime2) { Value = (object?)n.SentAt ?? DBNull.Value },
            new SqlParameter("@ErrorMessage", SqlDbType.NVarChar, 500) { Value = (object?)n.ErrorMessage ?? DBNull.Value }
        };

        int id = ExecuteScalar<int>(sql, p);
        n.NotificationId = id;
        return id;
    }

    public void UpdateStatus(int notificationId, string status, DateTime? sentAt = null, string? errorMessage = null)
    {
        const string sql = @"
            UPDATE dbo.EmailNotifications
            SET Status = @Status,
                SentAt = CASE WHEN @Status = 'Sent' THEN COALESCE(@SentAt, SYSUTCDATETIME()) ELSE SentAt END,
                ErrorMessage = @ErrorMessage
            WHERE NotificationId = @NotificationId;";

        string? safeError = string.IsNullOrWhiteSpace(errorMessage)
            ? null
            : (errorMessage.Length <= 500 ? errorMessage : errorMessage[..500]);

        var p = new[]
        {
            new SqlParameter("@NotificationId", SqlDbType.Int) { Value = notificationId },
            new SqlParameter("@Status", SqlDbType.NVarChar, 20) { Value = status },
            new SqlParameter("@SentAt", SqlDbType.DateTime2) { Value = (object?)sentAt ?? DBNull.Value },
            new SqlParameter("@ErrorMessage", SqlDbType.NVarChar, 500) { Value = (object?)safeError ?? DBNull.Value }
        };

        ExecuteNonQuery(sql, p);
    }

    public IReadOnlyList<EmailNotification> GetAllRecent(int count = 100)
    {
        string sql = $"SELECT TOP ({count}) * FROM dbo.EmailNotifications ORDER BY CreatedAt DESC;";
        return ExecuteReader(sql, MapNotification);
    }

    public IReadOnlyList<EmailNotification> GetByUserId(int userId, int count = 100)
    {
        string sql = $"SELECT TOP ({count}) * FROM dbo.EmailNotifications WHERE UserId = @UserId ORDER BY CreatedAt DESC;";
        var p = new[] { new SqlParameter("@UserId", SqlDbType.Int) { Value = userId } };
        return ExecuteReader(sql, MapNotification, p);
    }

    private static EmailNotification MapNotification(SqlDataReader rdr) => new()
    {
        NotificationId = rdr.GetInt32(rdr.GetOrdinal("NotificationId")),
        UserId = rdr.IsDBNull(rdr.GetOrdinal("UserId")) ? null : rdr.GetInt32(rdr.GetOrdinal("UserId")),
        Email = rdr.GetString(rdr.GetOrdinal("Email")),
        NotificationType = rdr.GetString(rdr.GetOrdinal("NotificationType")),
        Subject = rdr.IsDBNull(rdr.GetOrdinal("Subject")) ? null : rdr.GetString(rdr.GetOrdinal("Subject")),
        Status = rdr.GetString(rdr.GetOrdinal("Status")),
        CreatedAt = DateTime.SpecifyKind(rdr.GetDateTime(rdr.GetOrdinal("CreatedAt")), DateTimeKind.Utc),
        SentAt = rdr.IsDBNull(rdr.GetOrdinal("SentAt")) ? null : DateTime.SpecifyKind(rdr.GetDateTime(rdr.GetOrdinal("SentAt")), DateTimeKind.Utc),
        ErrorMessage = rdr.IsDBNull(rdr.GetOrdinal("ErrorMessage")) ? null : rdr.GetString(rdr.GetOrdinal("ErrorMessage"))
    };
}
