using Fortress.Core.Enums;
using Fortress.Core.Interfaces;
using Fortress.Core.Models.Domain;
using Fortress.Data.Connection;
using Microsoft.Data.SqlClient;
using System.Data;

namespace Fortress.Data.Repositories;

public class FileRepository : BaseRepository, IFileRepository
{
    public FileRepository(DatabaseConnection db) : base(db) { }

    public VaultFile? GetById(int fileId)
    {
        const string sql = "SELECT * FROM dbo.Files WHERE FileId = @FileId;";
        var p = new[] { new SqlParameter("@FileId", SqlDbType.Int) { Value = fileId } };
        return ExecuteReaderSingle(sql, MapFile, p);
    }

    public IReadOnlyList<VaultFile> GetFilesByVault(int vaultId)
    {
        const string sql = "SELECT * FROM dbo.Files WHERE VaultId = @VaultId AND Status = 'Active' ORDER BY UploadedAt DESC;";
        var p = new[] { new SqlParameter("@VaultId", SqlDbType.Int) { Value = vaultId } };
        return ExecuteReader(sql, MapFile, p);
    }

    public int InsertFile(VaultFile file)
    {
        var outParam = new SqlParameter("@NewFileId", SqlDbType.Int) { Direction = ParameterDirection.Output };
        var p = new[]
        {
            new SqlParameter("@VaultId", SqlDbType.Int) { Value = file.VaultId },
            new SqlParameter("@FileName", SqlDbType.NVarChar, 255) { Value = file.FileName },
            new SqlParameter("@StoredFileName", SqlDbType.NVarChar, 255) { Value = file.StoredFileName },
            new SqlParameter("@StoredPath", SqlDbType.NVarChar, 500) { Value = file.StoredPath },
            new SqlParameter("@Extension", SqlDbType.NVarChar, 15) { Value = file.Extension },
            new SqlParameter("@ContentType", SqlDbType.NVarChar, 100) { Value = (object?)file.ContentType ?? DBNull.Value },
            new SqlParameter("@SizeBytes", SqlDbType.BigInt) { Value = file.SizeBytes },
            new SqlParameter("@UploadedBy", SqlDbType.Int) { Value = file.UploadedBy },
            new SqlParameter("@FileHash", SqlDbType.VarBinary, 32) { Value = file.FileHash },
            outParam
        };

        ExecuteNonQuery("dbo.sp_UploadFileMetadata", p, CommandType.StoredProcedure);
        int newId = (int)outParam.Value;
        file.FileId = newId;
        return newId;
    }

    public void UpdateFileStatus(int fileId, string status)
    {
        const string sql = "UPDATE dbo.Files SET Status = @Status WHERE FileId = @FileId;";
        var p = new[]
        {
            new SqlParameter("@FileId", SqlDbType.Int) { Value = fileId },
            new SqlParameter("@Status", SqlDbType.NVarChar, 20) { Value = status }
        };
        ExecuteNonQuery(sql, p);
    }

    public void UpdateFileName(int fileId, string newFileName)
    {
        const string sql = "UPDATE dbo.Files SET FileName = @FileName WHERE FileId = @FileId;";
        var p = new[]
        {
            new SqlParameter("@FileId", SqlDbType.Int) { Value = fileId },
            new SqlParameter("@FileName", SqlDbType.NVarChar, 255) { Value = newFileName }
        };
        ExecuteNonQuery(sql, p);
    }

    public void UpdateFileAfterNewVersion(int fileId, string storedFileName, string storedPath, long sizeBytes, byte[] fileHash)
    {
        const string sql = @"
            UPDATE dbo.Files
            SET StoredFileName = @StoredFileName,
                StoredPath = @StoredPath,
                SizeBytes = @SizeBytes,
                FileHash = @FileHash,
                UploadedAt = SYSUTCDATETIME()
            WHERE FileId = @FileId;";
        var p = new[]
        {
            new SqlParameter("@FileId", SqlDbType.Int) { Value = fileId },
            new SqlParameter("@StoredFileName", SqlDbType.NVarChar, 255) { Value = storedFileName },
            new SqlParameter("@StoredPath", SqlDbType.NVarChar, 500) { Value = storedPath },
            new SqlParameter("@SizeBytes", SqlDbType.BigInt) { Value = sizeBytes },
            new SqlParameter("@FileHash", SqlDbType.VarBinary, 32) { Value = fileHash }
        };
        ExecuteNonQuery(sql, p);
    }

    public void InsertVersion(FileVersion version)
    {
        const string sql = @"
            INSERT INTO dbo.FileVersions (FileId, VersionNumber, StoredPath, FileHash, SizeBytes, UploadedBy, UploadedAt)
            VALUES (@FileId, @VersionNumber, @StoredPath, @FileHash, @SizeBytes, @UploadedBy, SYSUTCDATETIME());
            SELECT CAST(SCOPE_IDENTITY() AS INT);";

        var p = new[]
        {
            new SqlParameter("@FileId", SqlDbType.Int) { Value = version.FileId },
            new SqlParameter("@VersionNumber", SqlDbType.Int) { Value = version.VersionNumber },
            new SqlParameter("@StoredPath", SqlDbType.NVarChar, 500) { Value = version.StoredPath },
            new SqlParameter("@FileHash", SqlDbType.VarBinary, 32) { Value = version.FileHash },
            new SqlParameter("@SizeBytes", SqlDbType.BigInt) { Value = version.SizeBytes },
            new SqlParameter("@UploadedBy", SqlDbType.Int) { Value = version.UploadedBy }
        };

        int id = ExecuteScalar<int>(sql, p);
        version.VersionId = id;
    }

    public IReadOnlyList<FileVersion> GetVersions(int fileId)
    {
        const string sql = "SELECT * FROM dbo.FileVersions WHERE FileId = @FileId ORDER BY VersionNumber DESC;";
        var p = new[] { new SqlParameter("@FileId", SqlDbType.Int) { Value = fileId } };
        return ExecuteReader(sql, MapVersion, p);
    }

    private static VaultFile MapFile(SqlDataReader rdr)
    {
        string statusStr = rdr.GetString(rdr.GetOrdinal("Status"));
        Enum.TryParse<FileStatus>(statusStr, out var status);

        return new VaultFile
        {
            FileId = rdr.GetInt32(rdr.GetOrdinal("FileId")),
            VaultId = rdr.GetInt32(rdr.GetOrdinal("VaultId")),
            FileName = rdr.GetString(rdr.GetOrdinal("FileName")),
            StoredFileName = rdr.GetString(rdr.GetOrdinal("StoredFileName")),
            StoredPath = rdr.GetString(rdr.GetOrdinal("StoredPath")),
            Extension = rdr.GetString(rdr.GetOrdinal("Extension")),
            ContentType = rdr.IsDBNull(rdr.GetOrdinal("ContentType")) ? null : rdr.GetString(rdr.GetOrdinal("ContentType")),
            SizeBytes = rdr.GetInt64(rdr.GetOrdinal("SizeBytes")),
            UploadedBy = rdr.GetInt32(rdr.GetOrdinal("UploadedBy")),
            UploadedAt = rdr.GetDateTime(rdr.GetOrdinal("UploadedAt")),
            FileHash = (byte[])rdr["FileHash"],
            Status = status
        };
    }

    private static FileVersion MapVersion(SqlDataReader rdr)
    {
        return new FileVersion
        {
            VersionId = rdr.GetInt32(rdr.GetOrdinal("VersionId")),
            FileId = rdr.GetInt32(rdr.GetOrdinal("FileId")),
            VersionNumber = rdr.GetInt32(rdr.GetOrdinal("VersionNumber")),
            StoredPath = rdr.GetString(rdr.GetOrdinal("StoredPath")),
            FileHash = (byte[])rdr["FileHash"],
            SizeBytes = rdr.GetInt64(rdr.GetOrdinal("SizeBytes")),
            UploadedBy = rdr.GetInt32(rdr.GetOrdinal("UploadedBy")),
            UploadedAt = rdr.GetDateTime(rdr.GetOrdinal("UploadedAt"))
        };
    }
}
