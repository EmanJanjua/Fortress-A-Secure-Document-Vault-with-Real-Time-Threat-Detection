using Fortress.Core.Enums;
using Fortress.Core.Interfaces;
using Fortress.Core.Models.Domain;
using Fortress.Data.Connection;
using Microsoft.Data.SqlClient;
using System.Data;

namespace Fortress.Data.Repositories;

public class VaultRepository : BaseRepository, IVaultRepository
{
    public VaultRepository(DatabaseConnection db) : base(db) { }

    public Vault? GetById(int vaultId)
    {
        const string sql = "SELECT * FROM dbo.Vaults WHERE VaultId = @VaultId;";
        var p = new[] { new SqlParameter("@VaultId", SqlDbType.Int) { Value = vaultId } };
        return ExecuteReaderSingle(sql, MapVault, p);
    }

    public IReadOnlyList<Vault> GetAllVaults()
    {
        const string sql = "SELECT * FROM dbo.Vaults ORDER BY CreatedAt DESC;";
        return ExecuteReader(sql, MapVault);
    }

    public IReadOnlyList<Vault> GetVaultsByOwner(int ownerId)
    {
        const string sql = "SELECT * FROM dbo.Vaults WHERE OwnerId = @OwnerId AND IsActive = 1 ORDER BY CreatedAt DESC;";
        var p = new[] { new SqlParameter("@OwnerId", SqlDbType.Int) { Value = ownerId } };
        return ExecuteReader(sql, MapVault, p);
    }

    public IReadOnlyList<Vault> GetAccessibleVaults(int userId)
    {
        const string sql = @"
            SELECT DISTINCT V.*
            FROM dbo.Vaults V
            LEFT JOIN dbo.VaultAccess VA ON V.VaultId = VA.VaultId
            WHERE V.IsActive = 1
              AND (V.OwnerId = @UserId OR (VA.UserId = @UserId AND VA.CanView = 1 AND (VA.ExpiresAt IS NULL OR VA.ExpiresAt > SYSUTCDATETIME())))
            ORDER BY V.CreatedAt DESC;";

        var p = new[] { new SqlParameter("@UserId", SqlDbType.Int) { Value = userId } };
        return ExecuteReader(sql, MapVault, p);
    }

    public int CreateVault(Vault vault)
    {
        var outParam = new SqlParameter("@NewVaultId", SqlDbType.Int) { Direction = ParameterDirection.Output };
        var p = new[]
        {
            new SqlParameter("@Name", SqlDbType.NVarChar, 100) { Value = vault.Name },
            new SqlParameter("@Description", SqlDbType.NVarChar, 500) { Value = (object?)vault.Description ?? DBNull.Value },
            new SqlParameter("@Classification", SqlDbType.NVarChar, 20) { Value = vault.Classification.ToString() },
            new SqlParameter("@OwnerId", SqlDbType.Int) { Value = vault.OwnerId },
            outParam
        };

        ExecuteNonQuery("dbo.sp_CreateVault", p, CommandType.StoredProcedure);
        int newId = (int)outParam.Value;
        vault.VaultId = newId;
        return newId;
    }

    public void UpdateVault(Vault vault)
    {
        const string sql = @"
            UPDATE dbo.Vaults
            SET Name = @Name,
                Description = @Description,
                Classification = @Classification,
                IsActive = @IsActive,
                UpdatedAt = SYSUTCDATETIME()
            WHERE VaultId = @VaultId;";

        var p = new[]
        {
            new SqlParameter("@VaultId", SqlDbType.Int) { Value = vault.VaultId },
            new SqlParameter("@Name", SqlDbType.NVarChar, 100) { Value = vault.Name },
            new SqlParameter("@Description", SqlDbType.NVarChar, 500) { Value = (object?)vault.Description ?? DBNull.Value },
            new SqlParameter("@Classification", SqlDbType.NVarChar, 20) { Value = vault.Classification.ToString() },
            new SqlParameter("@IsActive", SqlDbType.Bit) { Value = vault.IsActive }
        };

        ExecuteNonQuery(sql, p);
    }

    public VaultAccess? GetAccess(int vaultId, int userId)
    {
        const string sql = "SELECT * FROM dbo.VaultAccess WHERE VaultId = @VaultId AND UserId = @UserId;";
        var p = new[]
        {
            new SqlParameter("@VaultId", SqlDbType.Int) { Value = vaultId },
            new SqlParameter("@UserId", SqlDbType.Int) { Value = userId }
        };
        return ExecuteReaderSingle(sql, MapVaultAccess, p);
    }

    public IReadOnlyList<VaultAccess> GetAccessList(int vaultId)
    {
        const string sql = "SELECT * FROM dbo.VaultAccess WHERE VaultId = @VaultId ORDER BY GrantedAt ASC;";
        var p = new[] { new SqlParameter("@VaultId", SqlDbType.Int) { Value = vaultId } };
        return ExecuteReader(sql, MapVaultAccess, p);
    }

    public void SetAccess(VaultAccess access)
    {
        const string sql = @"
            MERGE dbo.VaultAccess AS target
            USING (SELECT @VaultId AS VaultId, @UserId AS UserId) AS source
            ON (target.VaultId = source.VaultId AND target.UserId = source.UserId)
            WHEN MATCHED THEN
                UPDATE SET CanView = @CanView, CanDownload = @CanDownload, CanUpload = @CanUpload, CanShare = @CanShare, GrantedBy = @GrantedBy, ExpiresAt = @ExpiresAt
            WHEN NOT MATCHED THEN
                INSERT (VaultId, UserId, CanView, CanDownload, CanUpload, CanShare, GrantedAt, GrantedBy, ExpiresAt)
                VALUES (@VaultId, @UserId, @CanView, @CanDownload, @CanUpload, @CanShare, SYSUTCDATETIME(), @GrantedBy, @ExpiresAt);";

        var p = new[]
        {
            new SqlParameter("@VaultId", SqlDbType.Int) { Value = access.VaultId },
            new SqlParameter("@UserId", SqlDbType.Int) { Value = access.UserId },
            new SqlParameter("@CanView", SqlDbType.Bit) { Value = access.CanView },
            new SqlParameter("@CanDownload", SqlDbType.Bit) { Value = access.CanDownload },
            new SqlParameter("@CanUpload", SqlDbType.Bit) { Value = access.CanUpload },
            new SqlParameter("@CanShare", SqlDbType.Bit) { Value = access.CanShare },
            new SqlParameter("@GrantedBy", SqlDbType.Int) { Value = access.GrantedBy },
            new SqlParameter("@ExpiresAt", SqlDbType.DateTime2) { Value = (object?)access.ExpiresAt ?? DBNull.Value }
        };

        ExecuteNonQuery(sql, p);
    }

    public void RemoveAccess(int vaultId, int userId)
    {
        const string sql = "DELETE FROM dbo.VaultAccess WHERE VaultId = @VaultId AND UserId = @UserId;";
        var p = new[]
        {
            new SqlParameter("@VaultId", SqlDbType.Int) { Value = vaultId },
            new SqlParameter("@UserId", SqlDbType.Int) { Value = userId }
        };
        ExecuteNonQuery(sql, p);
    }

    private static Vault MapVault(SqlDataReader rdr)
    {
        string classStr = rdr.GetString(rdr.GetOrdinal("Classification"));
        Enum.TryParse<VaultClassification>(classStr.Replace(" ", ""), out var classification);

        return new Vault
        {
            VaultId = rdr.GetInt32(rdr.GetOrdinal("VaultId")),
            Name = rdr.GetString(rdr.GetOrdinal("Name")),
            Description = rdr.IsDBNull(rdr.GetOrdinal("Description")) ? "" : rdr.GetString(rdr.GetOrdinal("Description")),
            Classification = classification,
            OwnerId = rdr.GetInt32(rdr.GetOrdinal("OwnerId")),
            IsActive = rdr.GetBoolean(rdr.GetOrdinal("IsActive")),
            CreatedAt = rdr.GetDateTime(rdr.GetOrdinal("CreatedAt")),
            UpdatedAt = rdr.IsDBNull(rdr.GetOrdinal("UpdatedAt")) ? null : rdr.GetDateTime(rdr.GetOrdinal("UpdatedAt"))
        };
    }

    private static VaultAccess MapVaultAccess(SqlDataReader rdr)
    {
        return new VaultAccess
        {
            VaultId = rdr.GetInt32(rdr.GetOrdinal("VaultId")),
            UserId = rdr.GetInt32(rdr.GetOrdinal("UserId")),
            CanView = rdr.GetBoolean(rdr.GetOrdinal("CanView")),
            CanDownload = rdr.GetBoolean(rdr.GetOrdinal("CanDownload")),
            CanUpload = rdr.GetBoolean(rdr.GetOrdinal("CanUpload")),
            CanShare = rdr.GetBoolean(rdr.GetOrdinal("CanShare")),
            GrantedAt = rdr.GetDateTime(rdr.GetOrdinal("GrantedAt")),
            GrantedBy = rdr.GetInt32(rdr.GetOrdinal("GrantedBy")),
            ExpiresAt = HasColumn(rdr, "ExpiresAt") && !rdr.IsDBNull(rdr.GetOrdinal("ExpiresAt"))
                ? DateTime.SpecifyKind(rdr.GetDateTime(rdr.GetOrdinal("ExpiresAt")), DateTimeKind.Utc)
                : null
        };
    }

    private static bool HasColumn(SqlDataReader rdr, string columnName)
    {
        for (int i = 0; i < rdr.FieldCount; i++)
            if (string.Equals(rdr.GetName(i), columnName, StringComparison.OrdinalIgnoreCase))
                return true;
        return false;
    }
}
