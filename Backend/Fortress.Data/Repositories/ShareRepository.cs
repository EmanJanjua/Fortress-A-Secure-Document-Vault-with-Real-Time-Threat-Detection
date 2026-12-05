using Fortress.Shared.Contracts;
using Fortress.Shared.Models;
using Fortress.Modules.Module01_UserRoleManagement;
using Fortress.Core.Interfaces;
using Fortress.Core.Models.Domain;
using Fortress.Shared.Database;
using Microsoft.Data.SqlClient;
using System.Data;

namespace Fortress.Data.Repositories;

public class ShareRepository : BaseRepository, IShareRepository
{
    public ShareRepository(DatabaseConnection db) : base(db) { }

    public int CreateShareLink(ShareLink link)
    {
        const string sql = @"
            INSERT INTO dbo.ShareLinks
            (
                FileId, TokenHash, CreatedBy, CreatedAt, ExpiresAt, MaxViews, ViewsUsed, AllowDownload, RequiresOtp, IsRevoked
            )
            VALUES
            (
                @FileId, @TokenHash, @CreatedBy, SYSUTCDATETIME(), @ExpiresAt, @MaxViews, 0, @AllowDownload, @RequiresOtp, 0
            );
            SELECT CAST(SCOPE_IDENTITY() AS INT);";

        var p = new[]
        {
            new SqlParameter("@FileId", SqlDbType.Int) { Value = link.FileId },
            new SqlParameter("@TokenHash", SqlDbType.VarBinary, 32) { Value = link.TokenHash },
            new SqlParameter("@CreatedBy", SqlDbType.Int) { Value = link.CreatedBy },
            new SqlParameter("@ExpiresAt", SqlDbType.DateTime2) { Value = link.ExpiresAt },
            new SqlParameter("@MaxViews", SqlDbType.Int) { Value = link.MaxViews },
            new SqlParameter("@AllowDownload", SqlDbType.Bit) { Value = link.AllowDownload },
            new SqlParameter("@RequiresOtp", SqlDbType.Bit) { Value = link.RequiresOtp }
        };

        int id = ExecuteScalar<int>(sql, p);
        link.LinkId = id;
        return id;
    }

    public ShareLink? GetById(int linkId)
    {
        const string sql = "SELECT * FROM dbo.ShareLinks WHERE LinkId = @LinkId;";
        var p = new[] { new SqlParameter("@LinkId", SqlDbType.Int) { Value = linkId } };
        return ExecuteReaderSingle(sql, MapShareLink, p);
    }

    public ShareLink? GetByTokenHash(byte[] tokenHash)
    {
        const string sql = "SELECT * FROM dbo.ShareLinks WHERE TokenHash = @TokenHash;";
        var p = new[] { new SqlParameter("@TokenHash", SqlDbType.VarBinary, 32) { Value = tokenHash } };
        return ExecuteReaderSingle(sql, MapShareLink, p);
    }

    /// <summary>
    /// Atomic view increment preventing race conditions from exceeding MaxViews.
    /// Returns true if view was successfully claimed; false if expired or exhausted.
    /// </summary>
    public bool IncrementViewsUsed(int linkId)
    {
        const string sql = @"
            UPDATE dbo.ShareLinks
            SET ViewsUsed = ViewsUsed + 1
            WHERE LinkId = @LinkId
              AND IsRevoked = 0
              AND ExpiresAt > SYSUTCDATETIME()
              AND ViewsUsed < MaxViews;";

        var p = new[] { new SqlParameter("@LinkId", SqlDbType.Int) { Value = linkId } };
        int rows = ExecuteNonQuery(sql, p);
        return rows > 0;
    }

    public void RevokeLink(int linkId)
    {
        const string sql = "UPDATE dbo.ShareLinks SET IsRevoked = 1 WHERE LinkId = @LinkId;";
        var p = new[] { new SqlParameter("@LinkId", SqlDbType.Int) { Value = linkId } };
        ExecuteNonQuery(sql, p);
    }

    public IReadOnlyList<ShareLink> GetActiveLinks()
    {
        const string sql = @"
            SELECT * FROM dbo.ShareLinks
            WHERE IsRevoked = 0 AND ExpiresAt > SYSUTCDATETIME() AND ViewsUsed < MaxViews
            ORDER BY ExpiresAt ASC;";
        return ExecuteReader(sql, MapShareLink);
    }

    public IReadOnlyList<ShareLink> GetAllLinks()
    {
        const string sql = "SELECT * FROM dbo.ShareLinks ORDER BY CreatedAt DESC;";
        return ExecuteReader(sql, MapShareLink);
    }

    private static ShareLink MapShareLink(SqlDataReader rdr)
    {
        return new ShareLink
        {
            LinkId = rdr.GetInt32(rdr.GetOrdinal("LinkId")),
            FileId = rdr.GetInt32(rdr.GetOrdinal("FileId")),
            TokenHash = (byte[])rdr["TokenHash"],
            CreatedBy = rdr.GetInt32(rdr.GetOrdinal("CreatedBy")),
            CreatedAt = DateTime.SpecifyKind(rdr.GetDateTime(rdr.GetOrdinal("CreatedAt")), DateTimeKind.Utc),
            ExpiresAt = DateTime.SpecifyKind(rdr.GetDateTime(rdr.GetOrdinal("ExpiresAt")), DateTimeKind.Utc),
            MaxViews = rdr.GetInt32(rdr.GetOrdinal("MaxViews")),
            ViewsUsed = rdr.GetInt32(rdr.GetOrdinal("ViewsUsed")),
            AllowDownload = !HasColumn(rdr, "AllowDownload") || rdr.GetBoolean(rdr.GetOrdinal("AllowDownload")),
            RequiresOtp = !HasColumn(rdr, "RequiresOtp") || rdr.GetBoolean(rdr.GetOrdinal("RequiresOtp")),
            IsRevoked = rdr.GetBoolean(rdr.GetOrdinal("IsRevoked"))
        };
    }

    private static bool HasColumn(SqlDataReader rdr, string col)
    {
        for (int i = 0; i < rdr.FieldCount; i++)
            if (string.Equals(rdr.GetName(i), col, StringComparison.OrdinalIgnoreCase))
                return true;
        return false;
    }
}
