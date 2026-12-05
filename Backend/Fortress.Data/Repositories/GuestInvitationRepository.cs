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
/// ADO.NET repository managing GuestInvitations lifecycle in dbo.GuestInvitations.
/// </summary>
public class GuestInvitationRepository : BaseRepository, IGuestInvitationRepository
{
    public GuestInvitationRepository(DatabaseConnection db) : base(db) { }

    public int Insert(GuestInvitation invitation)
    {
        const string sql = @"
            INSERT INTO dbo.GuestInvitations (LinkId, GuestEmail, GuestUserId, InvitedAt, AcceptedAt, Status)
            VALUES (@LinkId, @GuestEmail, @GuestUserId, SYSUTCDATETIME(), @AcceptedAt, @Status);
            SELECT CAST(SCOPE_IDENTITY() AS INT);";

        var p = new[]
        {
            new SqlParameter("@LinkId", SqlDbType.Int) { Value = invitation.LinkId },
            new SqlParameter("@GuestEmail", SqlDbType.NVarChar, 254) { Value = invitation.GuestEmail },
            new SqlParameter("@GuestUserId", SqlDbType.Int) { Value = (object?)invitation.GuestUserId ?? DBNull.Value },
            new SqlParameter("@AcceptedAt", SqlDbType.DateTime2) { Value = (object?)invitation.AcceptedAt ?? DBNull.Value },
            new SqlParameter("@Status", SqlDbType.NVarChar, 20) { Value = invitation.Status }
        };

        int id = ExecuteScalar<int>(sql, p);
        invitation.InvitationId = id;
        return id;
    }

    public GuestInvitation? GetById(int invitationId)
    {
        const string sql = "SELECT * FROM dbo.GuestInvitations WHERE InvitationId = @Id;";
        var p = new[] { new SqlParameter("@Id", SqlDbType.Int) { Value = invitationId } };
        return ExecuteReaderSingle(sql, MapInvitation, p);
    }

    public GuestInvitation? GetPendingByLinkId(int linkId)
    {
        const string sql = "SELECT TOP 1 * FROM dbo.GuestInvitations WHERE LinkId = @LinkId AND Status = 'Pending' ORDER BY InvitedAt DESC;";
        var p = new[] { new SqlParameter("@LinkId", SqlDbType.Int) { Value = linkId } };
        return ExecuteReaderSingle(sql, MapInvitation, p);
    }

    public IReadOnlyList<GuestInvitation> GetAll()
    {
        const string sql = "SELECT * FROM dbo.GuestInvitations ORDER BY InvitedAt DESC;";
        return ExecuteReader(sql, MapInvitation);
    }

    public void MarkAccepted(int invitationId, int guestUserId)
    {
        const string sql = @"
            UPDATE dbo.GuestInvitations
            SET Status = 'Accepted',
                GuestUserId = @GuestUserId,
                AcceptedAt = SYSUTCDATETIME()
            WHERE InvitationId = @Id;";
        var p = new[]
        {
            new SqlParameter("@Id", SqlDbType.Int) { Value = invitationId },
            new SqlParameter("@GuestUserId", SqlDbType.Int) { Value = guestUserId }
        };
        ExecuteNonQuery(sql, p);
    }

    public void Revoke(int invitationId)
    {
        const string sql = "UPDATE dbo.GuestInvitations SET Status = 'Revoked' WHERE InvitationId = @Id;";
        var p = new[] { new SqlParameter("@Id", SqlDbType.Int) { Value = invitationId } };
        ExecuteNonQuery(sql, p);
    }

    private static GuestInvitation MapInvitation(SqlDataReader rdr) => new()
    {
        InvitationId = rdr.GetInt32(rdr.GetOrdinal("InvitationId")),
        LinkId = rdr.GetInt32(rdr.GetOrdinal("LinkId")),
        GuestEmail = rdr.GetString(rdr.GetOrdinal("GuestEmail")),
        GuestUserId = rdr.IsDBNull(rdr.GetOrdinal("GuestUserId")) ? null : rdr.GetInt32(rdr.GetOrdinal("GuestUserId")),
        InvitedAt = DateTime.SpecifyKind(rdr.GetDateTime(rdr.GetOrdinal("InvitedAt")), DateTimeKind.Utc),
        AcceptedAt = rdr.IsDBNull(rdr.GetOrdinal("AcceptedAt"))
            ? null : DateTime.SpecifyKind(rdr.GetDateTime(rdr.GetOrdinal("AcceptedAt")), DateTimeKind.Utc),
        Status = rdr.GetString(rdr.GetOrdinal("Status"))
    };
}
