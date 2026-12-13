using System.Data;
using Fortress.Modules.Module01_UserRoleManagement;
using Fortress.Modules.Module05_AccessControl;
using Fortress.Modules.Module06_VaultManagement;
using Fortress.Shared.Api;
using Fortress.Shared.Constants;
using Fortress.Shared.Contracts;
using Fortress.Shared.Database;
using Fortress.Shared.Enums;
using Fortress.Shared.Exceptions;
using Fortress.Shared.Models;
using Fortress.Shared.Utilities;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.SqlClient;

namespace Fortress.Modules.Module07_FileManagement;

// ==================== 1. DOMAIN MODEL ====================

public class VaultFile
{
    public int FileId { get; set; }
    public int VaultId { get; set; }
    public string FileName { get; set; } = string.Empty;
    public string StoredFileName { get; set; } = string.Empty;
    public string StoredPath { get; set; } = string.Empty;
    public string Extension { get; set; } = string.Empty;
    public string? ContentType { get; set; }
    public long SizeBytes { get; set; }
    public int UploadedBy { get; set; }
    public DateTime UploadedAt { get; set; } = DateTime.UtcNow;
    public byte[] FileHash { get; set; } = Array.Empty<byte>();
    public FileStatus Status { get; set; } = FileStatus.Active;
}

// ==================== 2. REQUEST DTO ====================

public record UpdateFileMetadataRequest(string FileName);

public record FileIntegrityResult(
    bool IsIntact,
    int FileId,
    string FileName,
    int? VersionNumber,
    string ExpectedHashHex,
    string ActualHashHex,
    string Status,
    string Message);

// ==================== 3. INTERFACES ====================

public interface IFileRepository
{
    VaultFile? GetById(int fileId);
    IReadOnlyList<VaultFile> GetFilesByVault(int vaultId);
    int InsertFile(VaultFile file);
    void UpdateFileName(int fileId, string newFileName);
    void UpdateFileStatus(int fileId, string status);
    void UpdateFileAfterNewVersion(int fileId, string storedFileName, string storedPath, long sizeBytes, byte[] fileHash);
    void InsertVersion(FileVersion version);
    IReadOnlyList<FileVersion> GetVersions(int fileId);
}

public interface IFileService
{
    VaultFile UploadFile(User user, int vaultId, string sourceFilePath, string? optionalDisplayName = null);
    VaultFile UploadFileStream(User user, int vaultId, Stream contentStream, string fileName, string? contentType = null, ITopSecretSession? activeSession = null);
    FileVersion UploadNewVersionStream(User user, int fileId, Stream contentStream, string fileName, ITopSecretSession? activeSession = null);
    VaultFile RenameFile(User user, int fileId, string newFileName, ITopSecretSession? activeSession = null);
    (Stream ContentStream, VaultFile Metadata) DownloadFile(User user, int fileId, int? versionNumber = null, ITopSecretSession? activeSession = null);
    (Stream ContentStream, VaultFile Metadata) DownloadFile(User user, int fileId);
    FileIntegrityResult VerifyFileIntegrity(User user, int fileId, int? versionNumber = null, ITopSecretSession? activeSession = null);
    void DeleteFile(User user, int fileId, ITopSecretSession? activeSession = null);
}

// ==================== 4. ADO.NET REPOSITORY ====================

/// <summary>
/// ADO.NET repository for dbo.Files, dbo.FileVersions, and dbo.sp_UploadFileMetadata.
/// </summary>
public class FileRepository : BaseRepository, IFileRepository
{
    public FileRepository(DatabaseConnection db) : base(db) { }

    public VaultFile? GetById(int fileId)
    {
        const string sql = "SELECT * FROM dbo.Files WHERE FileId = @FileId;";
        return ExecuteReaderSingle(sql, MapFile, new[] { new SqlParameter("@FileId", SqlDbType.Int) { Value = fileId } });
    }

    public IReadOnlyList<VaultFile> GetFilesByVault(int vaultId)
    {
        const string sql = "SELECT * FROM dbo.Files WHERE VaultId = @VaultId AND Status = 'Active' ORDER BY UploadedAt DESC;";
        return ExecuteReader(sql, MapFile, new[] { new SqlParameter("@VaultId", SqlDbType.Int) { Value = vaultId } });
    }

    public int InsertFile(VaultFile file)
    {
        var outParam = new SqlParameter("@NewFileId", SqlDbType.Int) { Direction = ParameterDirection.Output };
        var parameters = new[]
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

        ExecuteNonQuery("dbo.sp_UploadFileMetadata", parameters, CommandType.StoredProcedure);
        file.FileId = (int)outParam.Value;
        return file.FileId;
    }

    public void UpdateFileStatus(int fileId, string status)
    {
        const string sql = "UPDATE dbo.Files SET Status = @Status WHERE FileId = @FileId;";
        var parameters = new[]
        {
            new SqlParameter("@FileId", SqlDbType.Int) { Value = fileId },
            new SqlParameter("@Status", SqlDbType.NVarChar, 20) { Value = status }
        };
        ExecuteNonQuery(sql, parameters);
    }

    public void UpdateFileName(int fileId, string newFileName)
    {
        const string sql = "UPDATE dbo.Files SET FileName = @FileName WHERE FileId = @FileId;";
        var parameters = new[]
        {
            new SqlParameter("@FileId", SqlDbType.Int) { Value = fileId },
            new SqlParameter("@FileName", SqlDbType.NVarChar, 255) { Value = newFileName }
        };
        ExecuteNonQuery(sql, parameters);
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

        var parameters = new[]
        {
            new SqlParameter("@FileId", SqlDbType.Int) { Value = fileId },
            new SqlParameter("@StoredFileName", SqlDbType.NVarChar, 255) { Value = storedFileName },
            new SqlParameter("@StoredPath", SqlDbType.NVarChar, 500) { Value = storedPath },
            new SqlParameter("@SizeBytes", SqlDbType.BigInt) { Value = sizeBytes },
            new SqlParameter("@FileHash", SqlDbType.VarBinary, 32) { Value = fileHash }
        };
        ExecuteNonQuery(sql, parameters);
    }

    public void InsertVersion(FileVersion version)
    {
        const string sql = @"
            INSERT INTO dbo.FileVersions (FileId, VersionNumber, StoredPath, FileHash, SizeBytes, UploadedBy, UploadedAt)
            VALUES (@FileId, @VersionNumber, @StoredPath, @FileHash, @SizeBytes, @UploadedBy, SYSUTCDATETIME());
            SELECT CAST(SCOPE_IDENTITY() AS INT);";

        var parameters = new[]
        {
            new SqlParameter("@FileId", SqlDbType.Int) { Value = version.FileId },
            new SqlParameter("@VersionNumber", SqlDbType.Int) { Value = version.VersionNumber },
            new SqlParameter("@StoredPath", SqlDbType.NVarChar, 500) { Value = version.StoredPath },
            new SqlParameter("@FileHash", SqlDbType.VarBinary, 32) { Value = version.FileHash },
            new SqlParameter("@SizeBytes", SqlDbType.BigInt) { Value = version.SizeBytes },
            new SqlParameter("@UploadedBy", SqlDbType.Int) { Value = version.UploadedBy }
        };

        version.VersionId = ExecuteScalar<int>(sql, parameters);
    }

    public IReadOnlyList<FileVersion> GetVersions(int fileId)
    {
        const string sql = "SELECT * FROM dbo.FileVersions WHERE FileId = @FileId ORDER BY VersionNumber DESC;";
        return ExecuteReader(sql, MapVersion, new[] { new SqlParameter("@FileId", SqlDbType.Int) { Value = fileId } });
    }

    private static VaultFile MapFile(SqlDataReader rdr)
    {
        Enum.TryParse<FileStatus>(rdr.GetString(rdr.GetOrdinal("Status")), out var status);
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

    private static FileVersion MapVersion(SqlDataReader rdr) => new()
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

// ==================== 5. BUSINESS SERVICE ====================

/// <summary>
/// Manages secure document upload, extension & magic-byte validation, SHA-256 integrity,
/// path-traversal prevention, download, rename, and soft delete.
/// </summary>
public class FileService : IFileService
{
    private readonly IFileRepository _fileRepository;
    private readonly IAccessGuard _accessGuard;
    private readonly IAuditLogger _auditLogger;
    private readonly IThreatEngine _threatEngine;
    private readonly string _storageRoot;
    private readonly DatabaseConnection? _db;

    private const long MaxFileSizeBytes = 25 * 1024 * 1024; // 25 MB

    private static readonly HashSet<string> AllowedExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".pdf", ".docx", ".xlsx", ".jpg", ".jpeg", ".png", ".txt"
    };

    public FileService(
        IFileRepository fileRepository,
        IAccessGuard accessGuard,
        IAuditLogger auditLogger,
        IThreatEngine threatEngine,
        string? storageRoot = null,
        DatabaseConnection? db = null)
    {
        _fileRepository = fileRepository ?? throw new ArgumentNullException(nameof(fileRepository));
        _accessGuard = accessGuard ?? throw new ArgumentNullException(nameof(accessGuard));
        _auditLogger = auditLogger ?? throw new ArgumentNullException(nameof(auditLogger));
        _threatEngine = threatEngine ?? throw new ArgumentNullException(nameof(threatEngine));
        _db = db;

        _storageRoot = !string.IsNullOrWhiteSpace(storageRoot)
            ? Path.GetFullPath(storageRoot)
            : Path.GetFullPath(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "VaultStorage"));

        if (!Directory.Exists(_storageRoot))
            Directory.CreateDirectory(_storageRoot);
    }

    public VaultFile UploadFile(User user, int vaultId, string sourceFilePath, string? optionalDisplayName = null)
    {
        if (user == null) throw new ArgumentNullException(nameof(user));
        if (!File.Exists(sourceFilePath)) throw new FileNotFoundException("Source file does not exist.", sourceFilePath);

        using var sourceStream = new FileStream(sourceFilePath, FileMode.Open, FileAccess.Read, FileShare.Read);
        string displayName = optionalDisplayName ?? Path.GetFileName(sourceFilePath);
        return SaveNewFileInternal(user, vaultId, sourceStream, displayName, null, isOtpVerified: true);
    }

    public VaultFile UploadFileStream(
        User user,
        int vaultId,
        Stream contentStream,
        string fileName,
        string? contentType = null,
        ITopSecretSession? activeSession = null)
    {
        if (user == null) throw new ArgumentNullException(nameof(user));
        if (contentStream == null) throw new ArgumentNullException(nameof(contentStream));

        bool topSecretOk = activeSession != null && activeSession.HasValidTopSecretStepUp(vaultId);
        return SaveNewFileInternal(user, vaultId, contentStream, fileName, contentType, topSecretOk);
    }

    public FileVersion UploadNewVersionStream(
        User user,
        int fileId,
        Stream contentStream,
        string fileName,
        ITopSecretSession? activeSession = null)
    {
        if (user == null) throw new ArgumentNullException(nameof(user));
        if (contentStream == null) throw new ArgumentNullException(nameof(contentStream));

        var existing = _fileRepository.GetById(fileId);
        if (existing == null || existing.Status != FileStatus.Active)
            throw new FileNotFoundException("Target file not found or inactive.");

        bool topSecretOk = activeSession != null && activeSession.HasValidTopSecretStepUp(existing.VaultId);
        var ctx = new VaultAccessContext { VaultId = existing.VaultId, RequestedAction = "UPLOAD", IsOtpVerifiedForTopSecret = topSecretOk };
        if (!_accessGuard.Check(user, PermissionCodes.FileUpload, $"FileId:{fileId}", ctx))
            throw new AccessDeniedException("Permission denied to upload a new version.", PermissionCodes.FileUpload, $"FileId:{fileId}");

        string safeName = Path.GetFileName(fileName);
        string extension = Path.GetExtension(safeName).ToLowerInvariant();
        if (!string.Equals(extension, existing.Extension, StringComparison.OrdinalIgnoreCase))
            throw new FileValidationException($"New version extension '{extension}' must match '{existing.Extension}'.", safeName);

        var versions = _fileRepository.GetVersions(fileId);
        int nextVersion = GetNextVersionNumber(versions);

        var (storedFileName, relativeStoredPath, fullStoredPath, writtenBytes, fileHash) =
            WriteAndVerifyBlob(existing.VaultId, extension, safeName, contentStream);

        try
        {
            var newVer = new FileVersion
            {
                FileId = fileId,
                VersionNumber = nextVersion,
                StoredPath = relativeStoredPath,
                FileHash = fileHash,
                SizeBytes = writtenBytes,
                UploadedBy = user.UserId,
                UploadedAt = DateTime.UtcNow
            };

            _fileRepository.InsertVersion(newVer);
            _fileRepository.UpdateFileAfterNewVersion(fileId, storedFileName, relativeStoredPath, writtenBytes, fileHash);
            _auditLogger.Log(user.UserId, "FILE_VERSION_UPLOAD", $"FileId:{fileId}|v{nextVersion}", AuditResult.Allowed);
            return newVer;
        }
        catch
        {
            TryDeleteFile(fullStoredPath);
            throw;
        }
    }

    public VaultFile RenameFile(User user, int fileId, string newFileName, ITopSecretSession? activeSession = null)
    {
        if (user == null) throw new ArgumentNullException(nameof(user));
        var file = _fileRepository.GetById(fileId) ?? throw new FileNotFoundException("File not found.");

        bool topSecretOk = activeSession != null && activeSession.HasValidTopSecretStepUp(file.VaultId);
        var ctx = new VaultAccessContext { VaultId = file.VaultId, RequestedAction = "UPLOAD", IsOtpVerifiedForTopSecret = topSecretOk };
        if (!_accessGuard.Check(user, PermissionCodes.FileUpload, $"FileId:{fileId}", ctx))
            throw new AccessDeniedException("Permission denied to edit file metadata.", PermissionCodes.FileUpload, $"FileId:{fileId}");

        string sanitized = Path.GetFileName(newFileName?.Trim() ?? string.Empty);
        if (string.IsNullOrWhiteSpace(sanitized))
            throw new ArgumentException("File name cannot be empty.", nameof(newFileName));

        _fileRepository.UpdateFileName(fileId, sanitized);
        file.FileName = sanitized;
        _auditLogger.Log(user.UserId, "FILE_METADATA_UPDATE", $"FileId:{fileId}|{sanitized}", AuditResult.Allowed);
        return file;
    }

    public (Stream ContentStream, VaultFile Metadata) DownloadFile(
        User user,
        int fileId,
        int? versionNumber = null,
        ITopSecretSession? activeSession = null)
    {
        if (user == null) throw new ArgumentNullException(nameof(user));

        var file = _fileRepository.GetById(fileId);
        if (file == null || file.Status != FileStatus.Active)
            throw new FileNotFoundException("Requested file record not found or is quarantined.");

        bool topSecretOk = activeSession != null && activeSession.HasValidTopSecretStepUp(file.VaultId);
        var ctx = new VaultAccessContext { VaultId = file.VaultId, RequestedAction = "DOWNLOAD", IsOtpVerifiedForTopSecret = topSecretOk };
        if (!_accessGuard.Check(user, PermissionCodes.FileDownload, $"FileId:{fileId}", ctx))
            throw new AccessDeniedException("Download access denied for this file.", PermissionCodes.FileDownload, $"FileId:{fileId}");

        string targetRelativePath = file.StoredPath;
        byte[] expectedHash = file.FileHash;
        if (versionNumber.HasValue)
        {
            FileVersion? matchedVersion = FindVersionByNumber(
                _fileRepository.GetVersions(fileId),
                versionNumber.Value);

            if (matchedVersion == null)
                throw new FileNotFoundException($"Version {versionNumber.Value} not found.");

            targetRelativePath = matchedVersion.StoredPath;
            expectedHash = matchedVersion.FileHash;
        }

        // Prevent path traversal outside the storage root.
        string fullPath = Path.GetFullPath(Path.Combine(_storageRoot, targetRelativePath));
        if (!fullPath.StartsWith(_storageRoot, StringComparison.OrdinalIgnoreCase))
        {
            _threatEngine.RecordEvent(user.UserId, "ACCESS_DENIED", "Path traversal attack detected during download");
            _auditLogger.Log(user.UserId, "SECURITY_ALERT_PATH_TRAVERSAL", targetRelativePath, AuditResult.Denied);
            throw new FortressException("Security violation: Path traversal detected.");
        }

        if (!File.Exists(fullPath))
            throw new FileNotFoundException("Physical file not found in storage vault.");

        // Verify SHA-256 integrity before streaming bytes back.
        using (var verifyStream = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            byte[] currentHash = CryptoHelper.ComputeSha256(verifyStream);
            if (!CryptoHelper.ConstantTimeEquals(currentHash, expectedHash))
            {
                _auditLogger.Log(user.UserId, "FILE_INTEGRITY_TAMPERED", file.FileName, AuditResult.Denied);
                throw new FortressException("File integrity violation: The stored document has been modified on disk.");
            }
        }

        string label = versionNumber.HasValue ? $"{file.FileName} (v{versionNumber})" : file.FileName;
        _auditLogger.Log(user.UserId, "FILE_DOWNLOAD", label, AuditResult.Allowed);

        // Trigger EXCESS_DOWNLOAD if user downloaded more than 5 files in the last 2 minutes
        if (_db != null && HasExcessDownloads(user.UserId))
        {
            _threatEngine.RecordEvent(user.UserId, "EXCESS_DOWNLOAD", "More than 5 file downloads within 2 minutes");
        }

        var stream = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.Read);
        return (stream, file);
    }

    public (Stream ContentStream, VaultFile Metadata) DownloadFile(User user, int fileId) =>
        DownloadFile(user, fileId, null, null);

    /// <summary>
    /// Recomputes SHA-256 over the stored physical file on disk and compares it against
    /// the database FileHash without streaming the document back to the browser.
    /// </summary>
    public FileIntegrityResult VerifyFileIntegrity(
        User user,
        int fileId,
        int? versionNumber = null,
        ITopSecretSession? activeSession = null)
    {
        if (user == null) throw new ArgumentNullException(nameof(user));

        var file = _fileRepository.GetById(fileId);
        if (file == null || file.Status != FileStatus.Active)
            throw new FileNotFoundException("Requested file record not found or is inactive.");

        bool topSecretOk = activeSession != null && activeSession.HasValidTopSecretStepUp(file.VaultId);
        var ctx = new VaultAccessContext { VaultId = file.VaultId, RequestedAction = "VIEW", IsOtpVerifiedForTopSecret = topSecretOk };
        if (!_accessGuard.Check(user, PermissionCodes.FileView, $"FileId:{fileId}", ctx))
            throw new AccessDeniedException("View permission denied for this file.", PermissionCodes.FileView, $"FileId:{fileId}");

        string targetRelativePath = file.StoredPath;
        byte[] expectedHash = file.FileHash;
        if (versionNumber.HasValue)
        {
            FileVersion? matchedVersion = FindVersionByNumber(
                _fileRepository.GetVersions(fileId),
                versionNumber.Value);

            if (matchedVersion == null)
                throw new FileNotFoundException($"Version {versionNumber.Value} not found.");

            targetRelativePath = matchedVersion.StoredPath;
            expectedHash = matchedVersion.FileHash;
        }

        string expectedHex = CryptoHelper.ToHexString(expectedHash);
        string fullPath = Path.GetFullPath(Path.Combine(_storageRoot, targetRelativePath));
        if (!fullPath.StartsWith(_storageRoot, StringComparison.OrdinalIgnoreCase))
        {
            _threatEngine.RecordEvent(user.UserId, "ACCESS_DENIED", "Path traversal attack detected during integrity check");
            _auditLogger.Log(user.UserId, "SECURITY_ALERT_PATH_TRAVERSAL", targetRelativePath, AuditResult.Denied);
            return new FileIntegrityResult(false, fileId, file.FileName, versionNumber, expectedHex, string.Empty, "SecurityViolation", "Security violation: Path traversal detected.");
        }

        if (!File.Exists(fullPath))
        {
            _auditLogger.Log(user.UserId, "FILE_INTEGRITY_MISSING", file.FileName, AuditResult.Denied);
            return new FileIntegrityResult(false, fileId, file.FileName, versionNumber, expectedHex, string.Empty, "MissingOnDisk", "Physical file is missing from vault storage.");
        }

        byte[] actualHash;
        using (var verifyStream = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            actualHash = CryptoHelper.ComputeSha256(verifyStream);
        }

        string actualHex = CryptoHelper.ToHexString(actualHash);
        bool matches = CryptoHelper.ConstantTimeEquals(actualHash, expectedHash);
        string label = versionNumber.HasValue ? $"{file.FileName} (v{versionNumber})" : file.FileName;

        if (!matches)
        {
            _auditLogger.Log(user.UserId, "FILE_INTEGRITY_TAMPERED", label, AuditResult.Denied);
            return new FileIntegrityResult(false, fileId, file.FileName, versionNumber, expectedHex, actualHex, "Tampered", "SHA-256 mismatch: Stored document differs from its recorded digest.");
        }

        _auditLogger.Log(user.UserId, "FILE_INTEGRITY_VERIFIED", label, AuditResult.Allowed);
        return new FileIntegrityResult(true, fileId, file.FileName, versionNumber, expectedHex, actualHex, "Verified", "SHA-256 Verified: Physical file bytes match the recorded digest.");
    }

    public void DeleteFile(User user, int fileId, ITopSecretSession? activeSession = null)
    {
        if (user == null) throw new ArgumentNullException(nameof(user));
        var file = _fileRepository.GetById(fileId);
        if (file == null) return;

        bool topSecretOk = activeSession != null && activeSession.HasValidTopSecretStepUp(file.VaultId);
        var ctx = new VaultAccessContext { VaultId = file.VaultId, RequestedAction = "UPLOAD", IsOtpVerifiedForTopSecret = topSecretOk };
        if (!_accessGuard.Check(user, PermissionCodes.FileUpload, $"FileId:{fileId}", ctx))
            throw new AccessDeniedException("Permission denied to delete file.", "FILE_DELETE", $"FileId:{fileId}");

        _fileRepository.UpdateFileStatus(fileId, FileStatus.Deleted.ToString());
        _auditLogger.Log(user.UserId, "FILE_DELETE", file.FileName, AuditResult.Allowed);
    }

    private VaultFile SaveNewFileInternal(
        User user,
        int vaultId,
        Stream contentStream,
        string fileName,
        string? contentType,
        bool isOtpVerified)
    {
        string safeName = Path.GetFileName(fileName);
        if (string.IsNullOrWhiteSpace(safeName))
            throw new FileValidationException("File name cannot be empty.", fileName);

        var ctx = new VaultAccessContext { VaultId = vaultId, RequestedAction = "UPLOAD", IsOtpVerifiedForTopSecret = isOtpVerified };
        if (!_accessGuard.Check(user, PermissionCodes.FileUpload, $"VaultId:{vaultId}", ctx))
            throw new AccessDeniedException("Upload access denied to this vault.", PermissionCodes.FileUpload, $"VaultId:{vaultId}");

        string extension = Path.GetExtension(safeName).ToLowerInvariant();
        if (!AllowedExtensions.Contains(extension))
            throw new FileValidationException($"File extension '{extension}' is not permitted.", safeName);

        var (storedFileName, relativeStoredPath, fullStoredPath, writtenBytes, fileHash) =
            WriteAndVerifyBlob(vaultId, extension, safeName, contentStream);

        try
        {
            var vaultFile = new VaultFile
            {
                VaultId = vaultId,
                FileName = safeName,
                StoredFileName = storedFileName,
                StoredPath = relativeStoredPath,
                Extension = extension,
                ContentType = string.IsNullOrWhiteSpace(contentType) ? GetMimeType(extension) : contentType,
                SizeBytes = writtenBytes,
                UploadedBy = user.UserId,
                UploadedAt = DateTime.UtcNow,
                FileHash = fileHash,
                Status = FileStatus.Active
            };

            vaultFile.FileId = _fileRepository.InsertFile(vaultFile);
            _auditLogger.Log(user.UserId, "FILE_UPLOAD", safeName, AuditResult.Allowed);
            return vaultFile;
        }
        catch
        {
            // Compensation Pattern: clean up disk blob if SQL insert fails.
            TryDeleteFile(fullStoredPath);
            throw;
        }
    }

    private (string StoredFileName, string RelativePath, string FullPath, long WrittenBytes, byte[] FileHash) WriteAndVerifyBlob(
        int vaultId,
        string extension,
        string safeName,
        Stream contentStream)
    {
        string vaultDir = Path.Combine(_storageRoot, $"Vault_{vaultId}");
        if (!Directory.Exists(vaultDir))
            Directory.CreateDirectory(vaultDir);

        string storedFileName = $"{Guid.NewGuid():N}{extension}";
        string fullStoredPath = Path.Combine(vaultDir, storedFileName);
        string relativeStoredPath = Path.Combine($"Vault_{vaultId}", storedFileName);

        try
        {
            long writtenBytes;
            using (var dest = new FileStream(fullStoredPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                contentStream.CopyTo(dest);
                writtenBytes = dest.Length;
            }

            if (writtenBytes <= 0 || writtenBytes > MaxFileSizeBytes)
                throw new FileValidationException($"File size ({writtenBytes} bytes) exceeds allowed range (1 B - 25 MB).", safeName);

            ValidateFileSignature(fullStoredPath, extension);

            byte[] fileHash;
            using (var hashStream = new FileStream(fullStoredPath, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                fileHash = CryptoHelper.ComputeSha256(hashStream);
            }

            return (storedFileName, relativeStoredPath, fullStoredPath, writtenBytes, fileHash);
        }
        catch
        {
            TryDeleteFile(fullStoredPath);
            throw;
        }
    }

    private static int GetNextVersionNumber(IReadOnlyList<FileVersion> versions)
    {
        int maxVersion = 0;
        foreach (FileVersion ver in versions)
        {
            if (ver.VersionNumber > maxVersion)
                maxVersion = ver.VersionNumber;
        }
        return maxVersion + 1;
    }

    private static FileVersion? FindVersionByNumber(IReadOnlyList<FileVersion> versions, int versionNumber)
    {
        foreach (FileVersion ver in versions)
        {
            if (ver.VersionNumber == versionNumber)
                return ver;
        }
        return null;
    }

    private bool HasExcessDownloads(int userId, int threshold = 5, int windowMinutes = 2)
    {
        if (_db == null)
            return false;

        try
        {
            using var conn = _db.CreateAndOpenConnection();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = @"
                SELECT COUNT(*)
                FROM dbo.AuditLog
                WHERE UserId = @UserId
                  AND Action = 'FILE_DOWNLOAD'
                  AND Timestamp >= DATEADD(MINUTE, -@WindowMinutes, SYSUTCDATETIME());";
            cmd.Parameters.AddWithValue("@UserId", userId);
            cmd.Parameters.AddWithValue("@WindowMinutes", windowMinutes);
            int recentCount = Convert.ToInt32(cmd.ExecuteScalar() ?? 0);
            return recentCount > threshold;
        }
        catch
        {
            return false;
        }
    }

    private static void TryDeleteFile(string path)
    {
        if (File.Exists(path))
        {
            try { File.Delete(path); } catch { }
        }
    }

    private static void ValidateFileSignature(string path, string extension)
    {
        byte[] header = new byte[8];
        using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            int read = fs.Read(header, 0, header.Length);
            if (read < 4 && extension != ".txt")
                throw new FileValidationException("Corrupted or empty file.", Path.GetFileName(path));
        }

        bool valid = extension switch
        {
            ".pdf" => header[0] == 0x25 && header[1] == 0x50 && header[2] == 0x44 && header[3] == 0x46,
            ".docx" or ".xlsx" => header[0] == 0x50 && header[1] == 0x4B && header[2] == 0x03 && header[3] == 0x04,
            ".jpg" or ".jpeg" => header[0] == 0xFF && header[1] == 0xD8 && header[2] == 0xFF,
            ".png" => header[0] == 0x89 && header[1] == 0x50 && header[2] == 0x4E && header[3] == 0x47,
            ".txt" => true,
            _ => false
        };

        if (!valid)
            throw new FileValidationException($"File header signature does not match declared extension '{extension}'.", Path.GetFileName(path));
    }

    private static string GetMimeType(string extension) => extension switch
    {
        ".pdf" => "application/pdf",
        ".docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        ".xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        ".jpg" or ".jpeg" => "image/jpeg",
        ".png" => "image/png",
        ".txt" => "text/plain",
        _ => "application/octet-stream"
    };
}

// ==================== 6. WEB API CONTROLLER ====================

[ApiController]
[RequireAuth]
[Route("api")]
public class FilesController : ControllerBase
{
    private readonly IVaultService _vaultService;
    private readonly IFileService _fileService;
    private readonly IFileRepository _fileRepository;
    private readonly IVaultRepository _vaultRepository;
    private readonly IAccessGuard _accessGuard;
    private readonly IOtpService _otpService;
    private readonly ITopSecretSessionManager _sessionManager;
    private readonly IUserRepository? _userRepository;

    public FilesController(
        IVaultService vaultService,
        IFileService fileService,
        IFileRepository fileRepository,
        IVaultRepository vaultRepository,
        IAccessGuard accessGuard,
        IOtpService otpService,
        ITopSecretSessionManager sessionManager,
        IUserRepository? userRepository = null)
    {
        _vaultService = vaultService;
        _fileService = fileService;
        _fileRepository = fileRepository;
        _vaultRepository = vaultRepository;
        _accessGuard = accessGuard;
        _otpService = otpService;
        _sessionManager = sessionManager;
        _userRepository = userRepository;
    }

    [HttpGet("vaults/{vaultId:int}/files")]
    public IActionResult GetVaultFiles(int vaultId)
    {
        var user = CurrentUser();
        var session = CurrentSession();
        if (user == null || session == null)
            return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        string? stepUpOtp = Request.Headers["X-StepUp-Otp"].FirstOrDefault();
        var files = _vaultService.GetVaultFiles(user, vaultId, stepUpOtp, session);
        var result = new List<object>();
        foreach (VaultFile f in files)
            result.Add(MapFileDto(f));
        return Ok(result);
    }

    [HttpPost("vaults/{vaultId:int}/files")]
    [RequestSizeLimit(30 * 1024 * 1024)]
    public IActionResult UploadFile(int vaultId, IFormFile file)
    {
        var user = CurrentUser();
        var session = CurrentSession();
        if (user == null || session == null)
            return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        if (file == null || file.Length == 0)
            throw new FileValidationException("Uploaded file payload is empty.");

        EnsureTopSecretStepUpIfHeaderProvided(user, session, vaultId);
        using var stream = file.OpenReadStream();
        var saved = _fileService.UploadFileStream(user, vaultId, stream, file.FileName, file.ContentType, session);
        return StatusCode(StatusCodes.Status201Created, MapFileDto(saved));
    }

    [HttpGet("files/{fileId:int}")]
    public IActionResult GetFileById(int fileId)
    {
        var user = CurrentUser();
        var session = CurrentSession();
        if (user == null || session == null)
            return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        var file = _fileRepository.GetById(fileId);
        if (file == null || file.Status != FileStatus.Active)
            return NotFound(new ApiErrorResponse(404, "NOT_FOUND", "File not found."));

        EnsureTopSecretStepUpIfHeaderProvided(user, session, file.VaultId);
        var ctx = new VaultAccessContext
        {
            VaultId = file.VaultId,
            RequestedAction = "VIEW",
            IsOtpVerifiedForTopSecret = session.HasValidTopSecretStepUp(file.VaultId)
        };
        if (!_accessGuard.Check(user, PermissionCodes.FileView, $"FileId:{fileId}", ctx))
            throw new AccessDeniedException("Permission denied to view file details.", PermissionCodes.FileView, $"FileId:{fileId}");

        var versions = new List<object>();
        foreach (FileVersion v in _fileRepository.GetVersions(fileId))
        {
            versions.Add(new
            {
                v.VersionId,
                v.FileId,
                v.VersionNumber,
                v.SizeBytes,
                fileHashHex = CryptoHelper.ToHexString(v.FileHash),
                v.UploadedBy,
                v.UploadedAt
            });
        }

        var vault = _vaultRepository.GetById(file.VaultId);
        var uploader = _userRepository?.GetById(file.UploadedBy);

        return Ok(new
        {
            file.FileId,
            file.VaultId,
            vaultName = vault?.Name ?? $"Vault #{file.VaultId}",
            vaultClassification = vault?.Classification.ToString() ?? "Normal",
            file.FileName,
            file.Extension,
            file.ContentType,
            file.SizeBytes,
            file.UploadedBy,
            uploadedByName = uploader?.FullName ?? $"User #{file.UploadedBy}",
            file.UploadedAt,
            fileHashHex = CryptoHelper.ToHexString(file.FileHash),
            status = file.Status.ToString(),
            versions
        });
    }

    [HttpPut("files/{fileId:int}")]
    public IActionResult UpdateFileMetadata(int fileId, [FromBody] UpdateFileMetadataRequest req)
    {
        var user = CurrentUser();
        var session = CurrentSession();
        if (user == null || session == null)
            return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        var file = _fileRepository.GetById(fileId);
        if (file == null) return NotFound(new ApiErrorResponse(404, "NOT_FOUND", "File not found."));

        EnsureTopSecretStepUpIfHeaderProvided(user, session, file.VaultId);
        var updated = _fileService.RenameFile(user, fileId, req.FileName, session);
        return Ok(MapFileDto(updated));
    }

    [HttpPost("files/{fileId:int}/versions")]
    [RequestSizeLimit(30 * 1024 * 1024)]
    public IActionResult UploadFileVersion(int fileId, IFormFile file)
    {
        var user = CurrentUser();
        var session = CurrentSession();
        if (user == null || session == null)
            return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        var existing = _fileRepository.GetById(fileId);
        if (existing == null) return NotFound(new ApiErrorResponse(404, "NOT_FOUND", "File not found."));

        if (file == null || file.Length == 0)
            throw new FileValidationException("Uploaded version payload is empty.");

        EnsureTopSecretStepUpIfHeaderProvided(user, session, existing.VaultId);
        using var stream = file.OpenReadStream();
        var ver = _fileService.UploadNewVersionStream(user, fileId, stream, file.FileName, session);

        return StatusCode(StatusCodes.Status201Created, new
        {
            ver.VersionId,
            ver.FileId,
            ver.VersionNumber,
            ver.SizeBytes,
            fileHashHex = CryptoHelper.ToHexString(ver.FileHash),
            ver.UploadedBy,
            ver.UploadedAt
        });
    }

    [HttpGet("files/{fileId:int}/download")]
    public IActionResult DownloadFile(int fileId, [FromQuery] int? version = null)
    {
        var user = CurrentUser();
        var session = CurrentSession();
        if (user == null || session == null)
            return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        var existing = _fileRepository.GetById(fileId);
        if (existing == null || existing.Status != FileStatus.Active)
            return NotFound(new ApiErrorResponse(404, "NOT_FOUND", "File not found."));

        EnsureTopSecretStepUpIfHeaderProvided(user, session, existing.VaultId);
        var (stream, meta) = _fileService.DownloadFile(user, fileId, version, session);
        return File(stream, meta.ContentType ?? "application/octet-stream", meta.FileName);
    }

    [HttpGet("files/{fileId:int}/verify")]
    public IActionResult VerifyFile(int fileId, [FromQuery] int? version = null)
    {
        var user = CurrentUser();
        var session = CurrentSession();
        if (user == null || session == null)
            return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        var existing = _fileRepository.GetById(fileId);
        if (existing == null || existing.Status != FileStatus.Active)
            return NotFound(new ApiErrorResponse(404, "NOT_FOUND", "File not found."));

        EnsureTopSecretStepUpIfHeaderProvided(user, session, existing.VaultId);
        var result = _fileService.VerifyFileIntegrity(user, fileId, version, session);
        return Ok(result);
    }

    [HttpDelete("files/{fileId:int}")]
    public IActionResult DeleteFile(int fileId)
    {
        var user = CurrentUser();
        var session = CurrentSession();
        if (user == null || session == null)
            return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        var existing = _fileRepository.GetById(fileId);
        if (existing == null) return NotFound(new ApiErrorResponse(404, "NOT_FOUND", "File not found."));

        EnsureTopSecretStepUpIfHeaderProvided(user, session, existing.VaultId);
        _fileService.DeleteFile(user, fileId, session);
        return Ok(new { deleted = true, fileId });
    }

    private void EnsureTopSecretStepUpIfHeaderProvided(User user, ITopSecretSession session, int vaultId)
    {
        var vault = _vaultRepository.GetById(vaultId);
        if (vault?.Classification != VaultClassification.TopSecret || user.IsSystemAccount)
            return;

        if (session.HasValidTopSecretStepUp(vaultId))
            return;

        string? headerOtp = Request.Headers["X-StepUp-Otp"].FirstOrDefault();
        if (!string.IsNullOrWhiteSpace(headerOtp))
        {
            _otpService.VerifyOtp(user.UserId, OtpPurpose.SENSITIVE_ACTION, headerOtp);
            DateTime expiresAt = DateTime.UtcNow.AddMinutes(10);
            _sessionManager.GrantTopSecretAccess(session.SessionId, vaultId, expiresAt);
            session.SetTopSecretStepUp(vaultId, expiresAt);
        }
    }

    private User? CurrentUser() => HttpContext.Items[SecurityDefaults.CurrentUserItemKey] as User;
    private ITopSecretSession? CurrentSession() => HttpContext.Items[SecurityDefaults.CurrentSessionItemKey] as ITopSecretSession;

    private object MapFileDto(VaultFile f)
    {
        var vault = _vaultRepository.GetById(f.VaultId);
        var uploader = _userRepository?.GetById(f.UploadedBy);
        int versionCount = _fileRepository.GetVersions(f.FileId).Count;
        return new
        {
            f.FileId,
            f.VaultId,
            vaultName = vault?.Name ?? $"Vault #{f.VaultId}",
            vaultClassification = vault?.Classification.ToString() ?? "Normal",
            f.FileName,
            f.Extension,
            f.ContentType,
            f.SizeBytes,
            versionCount = Math.Max(1, versionCount),
            f.UploadedBy,
            uploadedByName = uploader?.FullName ?? $"User #{f.UploadedBy}",
            uploadedAt = DateTime.SpecifyKind(f.UploadedAt, DateTimeKind.Utc),
            fileHashHex = CryptoHelper.ToHexString(f.FileHash),
            status = f.Status.ToString()
        };
    }
}
