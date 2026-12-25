using System.Data;
using Fortress.Modules.Module01_UserRoleManagement;
using Fortress.Modules.Module05_AccessControl;
using Fortress.Modules.Module06_VaultManagement;
using Fortress.Modules.Module08_FileVersioning;
using Fortress.Modules.Module11_ThreatDetection;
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

// ==================== 1. MODEL & DTOs ====================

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

// ==================== 2. INTERFACES ====================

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

// ==================== 3. ADO.NET REPOSITORY ====================

/// <summary>
/// ADO.NET repository for dbo.Files, dbo.FileVersions, and dbo.sp_UploadFileMetadata.
/// </summary>
public class FileRepository : BaseRepository, IFileRepository
{
    public FileRepository(DatabaseConnection db) : base(db) { }

    public VaultFile? GetById(int fileId) =>
        ExecuteReaderSingle("SELECT * FROM dbo.Files WHERE FileId = @FileId;", MapFile, [Param("@FileId", SqlDbType.Int, fileId)]);

    public IReadOnlyList<VaultFile> GetFilesByVault(int vaultId) =>
        ExecuteReader(
            "SELECT * FROM dbo.Files WHERE VaultId = @VaultId AND Status = 'Active' ORDER BY UploadedAt DESC;",
            MapFile,
            [Param("@VaultId", SqlDbType.Int, vaultId)]);

    public int InsertFile(VaultFile file)
    {
        var outId = new SqlParameter("@NewFileId", SqlDbType.Int) { Direction = ParameterDirection.Output };
        ExecuteNonQuery("dbo.sp_UploadFileMetadata", [
            Param("@VaultId", SqlDbType.Int, file.VaultId),
            Param("@FileName", SqlDbType.NVarChar, file.FileName, 255),
            Param("@StoredFileName", SqlDbType.NVarChar, file.StoredFileName, 255),
            Param("@StoredPath", SqlDbType.NVarChar, file.StoredPath, 500),
            Param("@Extension", SqlDbType.NVarChar, file.Extension, 15),
            Param("@ContentType", SqlDbType.NVarChar, (object?)file.ContentType ?? DBNull.Value, 100),
            Param("@SizeBytes", SqlDbType.BigInt, file.SizeBytes),
            Param("@UploadedBy", SqlDbType.Int, file.UploadedBy),
            Param("@FileHash", SqlDbType.VarBinary, file.FileHash, 32),
            outId
        ], CommandType.StoredProcedure);

        file.FileId = (int)outId.Value;
        return file.FileId;
    }

    public void UpdateFileStatus(int fileId, string status) =>
        ExecuteNonQuery("UPDATE dbo.Files SET Status = @Status WHERE FileId = @FileId;", [
            Param("@FileId", SqlDbType.Int, fileId),
            Param("@Status", SqlDbType.NVarChar, status, 20)
        ]);

    public void UpdateFileName(int fileId, string newFileName) =>
        ExecuteNonQuery("UPDATE dbo.Files SET FileName = @FileName WHERE FileId = @FileId;", [
            Param("@FileId", SqlDbType.Int, fileId),
            Param("@FileName", SqlDbType.NVarChar, newFileName, 255)
        ]);

    public void UpdateFileAfterNewVersion(int fileId, string storedFileName, string storedPath, long sizeBytes, byte[] fileHash) =>
        ExecuteNonQuery(@"
            UPDATE dbo.Files
            SET StoredFileName = @StoredFileName, StoredPath = @StoredPath, SizeBytes = @SizeBytes, FileHash = @FileHash, UploadedAt = SYSUTCDATETIME()
            WHERE FileId = @FileId;", [
            Param("@FileId", SqlDbType.Int, fileId),
            Param("@StoredFileName", SqlDbType.NVarChar, storedFileName, 255),
            Param("@StoredPath", SqlDbType.NVarChar, storedPath, 500),
            Param("@SizeBytes", SqlDbType.BigInt, sizeBytes),
            Param("@FileHash", SqlDbType.VarBinary, fileHash, 32)
        ]);

    public void InsertVersion(FileVersion version)
    {
        const string sql = @"
            INSERT INTO dbo.FileVersions (FileId, VersionNumber, StoredPath, FileHash, SizeBytes, UploadedBy, UploadedAt)
            VALUES (@FileId, @VersionNumber, @StoredPath, @FileHash, @SizeBytes, @UploadedBy, SYSUTCDATETIME());
            SELECT CAST(SCOPE_IDENTITY() AS INT);";

        version.VersionId = ExecuteScalar<int>(sql, [
            Param("@FileId", SqlDbType.Int, version.FileId),
            Param("@VersionNumber", SqlDbType.Int, version.VersionNumber),
            Param("@StoredPath", SqlDbType.NVarChar, version.StoredPath, 500),
            Param("@FileHash", SqlDbType.VarBinary, version.FileHash, 32),
            Param("@SizeBytes", SqlDbType.BigInt, version.SizeBytes),
            Param("@UploadedBy", SqlDbType.Int, version.UploadedBy)
        ]);
    }

    public IReadOnlyList<FileVersion> GetVersions(int fileId) =>
        ExecuteReader("SELECT * FROM dbo.FileVersions WHERE FileId = @FileId ORDER BY VersionNumber DESC;", MapVersion, [Param("@FileId", SqlDbType.Int, fileId)]);

    private static SqlParameter Param(string name, SqlDbType type, object? value, int? size = null)
    {
        var p = new SqlParameter(name, type) { Value = value ?? DBNull.Value };
        if (size.HasValue) p.Size = size.Value;
        return p;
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

// ==================== 4. BUSINESS SERVICE ====================

/// <summary>
/// Manages document upload, file-type &amp; magic-byte checks, SHA-256 integrity verification,
/// path-traversal protection, download, rename, and soft delete.
/// </summary>
public class FileService : IFileService
{
    private readonly IFileRepository _fileRepository;
    private readonly IAccessGuard _accessGuard;
    private readonly IAuditLogger _auditLogger;
    private readonly IThreatEngine _threatEngine;
    private readonly string _storageRoot;
    private readonly DatabaseConnection? _db;

    private const long MaxFileSizeBytes = 25 * 1024 * 1024;
    private static readonly HashSet<string> AllowedExtensions = new(StringComparer.OrdinalIgnoreCase)
        { ".pdf", ".docx", ".xlsx", ".jpg", ".jpeg", ".png", ".txt" };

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
        ArgumentNullException.ThrowIfNull(user);
        if (!File.Exists(sourceFilePath)) throw new FileNotFoundException("Source file does not exist.", sourceFilePath);

        using var sourceStream = new FileStream(sourceFilePath, FileMode.Open, FileAccess.Read, FileShare.Read);
        return SaveNewFileInternal(user, vaultId, sourceStream, optionalDisplayName ?? Path.GetFileName(sourceFilePath), null, isOtpVerified: true);
    }

    public VaultFile UploadFileStream(User user, int vaultId, Stream contentStream, string fileName, string? contentType = null, ITopSecretSession? activeSession = null)
    {
        ArgumentNullException.ThrowIfNull(user);
        ArgumentNullException.ThrowIfNull(contentStream);
        bool topSecretOk = activeSession != null && activeSession.HasValidTopSecretStepUp(vaultId);
        return SaveNewFileInternal(user, vaultId, contentStream, fileName, contentType, topSecretOk);
    }

    public FileVersion UploadNewVersionStream(User user, int fileId, Stream contentStream, string fileName, ITopSecretSession? activeSession = null)
    {
        ArgumentNullException.ThrowIfNull(user);
        ArgumentNullException.ThrowIfNull(contentStream);

        var existing = GetActiveFileOrThrow(fileId, "Target file not found or inactive.");
        EnsureVaultAccess(user, existing.VaultId, PermissionCodes.FileUpload, "UPLOAD", $"FileId:{fileId}", "Permission denied to upload a new version.", activeSession);

        string safeName = Path.GetFileName(fileName);
        string extension = Path.GetExtension(safeName).ToLowerInvariant();
        if (!string.Equals(extension, existing.Extension, StringComparison.OrdinalIgnoreCase))
            throw new FileValidationException($"New version extension '{extension}' must match '{existing.Extension}'.", safeName);

        int nextVersion = FileVersioningHelper.GetNextVersionNumber(_fileRepository.GetVersions(fileId));
        var (storedName, relativePath, fullPath, writtenBytes, fileHash) = WriteAndVerifyBlob(existing.VaultId, extension, safeName, contentStream);

        try
        {
            var newVer = new FileVersion
            {
                FileId = fileId,
                VersionNumber = nextVersion,
                StoredPath = relativePath,
                FileHash = fileHash,
                SizeBytes = writtenBytes,
                UploadedBy = user.UserId,
                UploadedAt = DateTime.UtcNow
            };

            _fileRepository.InsertVersion(newVer);
            _fileRepository.UpdateFileAfterNewVersion(fileId, storedName, relativePath, writtenBytes, fileHash);
            _auditLogger.Log(user.UserId, "FILE_VERSION_UPLOAD", $"FileId:{fileId}|v{nextVersion}", AuditResult.Allowed);
            return newVer;
        }
        catch
        {
            TryDeleteFile(fullPath);
            throw;
        }
    }

    public VaultFile RenameFile(User user, int fileId, string newFileName, ITopSecretSession? activeSession = null)
    {
        ArgumentNullException.ThrowIfNull(user);
        var file = _fileRepository.GetById(fileId) ?? throw new FileNotFoundException("File not found.");
        EnsureVaultAccess(user, file.VaultId, PermissionCodes.FileUpload, "UPLOAD", $"FileId:{fileId}", "Permission denied to edit file metadata.", activeSession);

        string sanitized = Path.GetFileName(newFileName?.Trim() ?? string.Empty);
        if (string.IsNullOrWhiteSpace(sanitized))
            throw new ArgumentException("File name cannot be empty.", nameof(newFileName));

        _fileRepository.UpdateFileName(fileId, sanitized);
        file.FileName = sanitized;
        _auditLogger.Log(user.UserId, "FILE_METADATA_UPDATE", $"FileId:{fileId}|{sanitized}", AuditResult.Allowed);
        return file;
    }

    public (Stream ContentStream, VaultFile Metadata) DownloadFile(User user, int fileId) =>
        DownloadFile(user, fileId, null, null);

    public (Stream ContentStream, VaultFile Metadata) DownloadFile(User user, int fileId, int? versionNumber = null, ITopSecretSession? activeSession = null)
    {
        ArgumentNullException.ThrowIfNull(user);
        var file = GetActiveFileOrThrow(fileId, "Requested file record not found or is quarantined.");
        EnsureVaultAccess(user, file.VaultId, PermissionCodes.FileDownload, "DOWNLOAD", $"FileId:{fileId}", "Download access denied for this file.", activeSession);

        var (relativePath, expectedHash, fullPath, isSafe) = ResolveTargetLocation(fileId, file, versionNumber);
        if (!isSafe)
        {
            _threatEngine.RecordEvent(user.UserId, "ACCESS_DENIED", "Path traversal attack detected during download");
            _auditLogger.Log(user.UserId, "SECURITY_ALERT_PATH_TRAVERSAL", relativePath, AuditResult.Denied);
            throw new FortressException("Security violation: Path traversal detected.");
        }

        if (!File.Exists(fullPath))
            throw new FileNotFoundException("Physical file not found in storage vault.");

        using (var verifyStream = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            if (!FileVersioningHelper.VerifyChecksumMatches(verifyStream, expectedHash))
            {
                _auditLogger.Log(user.UserId, "FILE_INTEGRITY_TAMPERED", file.FileName, AuditResult.Denied);
                throw new FortressException("File integrity violation: The stored document has been modified on disk.");
            }
        }

        string label = versionNumber.HasValue ? $"{file.FileName} (v{versionNumber})" : file.FileName;
        _auditLogger.Log(user.UserId, "FILE_DOWNLOAD", label, AuditResult.Allowed);

        if (_db != null && ThreatDetector.HasExcessDownloads(_db, user.UserId))
            _threatEngine.RecordEvent(user.UserId, "EXCESS_DOWNLOAD", "More than 5 file downloads within 2 minutes");

        return (new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.Read), file);
    }

    /// <summary>
    /// Recomputes SHA-256 over the stored file on disk and compares it against the stored FileHash.
    /// </summary>
    public FileIntegrityResult VerifyFileIntegrity(User user, int fileId, int? versionNumber = null, ITopSecretSession? activeSession = null)
    {
        ArgumentNullException.ThrowIfNull(user);
        var file = GetActiveFileOrThrow(fileId, "Requested file record not found or is inactive.");
        EnsureVaultAccess(user, file.VaultId, PermissionCodes.FileView, "VIEW", $"FileId:{fileId}", "View permission denied for this file.", activeSession);

        var (relativePath, expectedHash, fullPath, isSafe) = ResolveTargetLocation(fileId, file, versionNumber);
        string expectedHex = CryptoHelper.ToHexString(expectedHash);

        if (!isSafe)
        {
            _threatEngine.RecordEvent(user.UserId, "ACCESS_DENIED", "Path traversal attack detected during integrity check");
            _auditLogger.Log(user.UserId, "SECURITY_ALERT_PATH_TRAVERSAL", relativePath, AuditResult.Denied);
            return new FileIntegrityResult(false, fileId, file.FileName, versionNumber, expectedHex, string.Empty, "SecurityViolation", "Security violation: Path traversal detected.");
        }

        if (!File.Exists(fullPath))
        {
            _auditLogger.Log(user.UserId, "FILE_INTEGRITY_MISSING", file.FileName, AuditResult.Denied);
            return new FileIntegrityResult(false, fileId, file.FileName, versionNumber, expectedHex, string.Empty, "MissingOnDisk", "Physical file is missing from vault storage.");
        }

        byte[] actualHash;
        using (var fs = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.Read))
            actualHash = CryptoHelper.ComputeSha256(fs);

        string actualHex = CryptoHelper.ToHexString(actualHash);
        string label = versionNumber.HasValue ? $"{file.FileName} (v{versionNumber})" : file.FileName;

        if (!CryptoHelper.ConstantTimeEquals(actualHash, expectedHash))
        {
            _auditLogger.Log(user.UserId, "FILE_INTEGRITY_TAMPERED", label, AuditResult.Denied);
            return new FileIntegrityResult(false, fileId, file.FileName, versionNumber, expectedHex, actualHex, "Tampered", "SHA-256 mismatch: Stored document differs from its recorded digest.");
        }

        _auditLogger.Log(user.UserId, "FILE_INTEGRITY_VERIFIED", label, AuditResult.Allowed);
        return new FileIntegrityResult(true, fileId, file.FileName, versionNumber, expectedHex, actualHex, "Verified", "SHA-256 Verified: Physical file bytes match the recorded digest.");
    }

    public void DeleteFile(User user, int fileId, ITopSecretSession? activeSession = null)
    {
        ArgumentNullException.ThrowIfNull(user);
        var file = _fileRepository.GetById(fileId);
        if (file == null) return;

        bool topSecretOk = activeSession != null && activeSession.HasValidTopSecretStepUp(file.VaultId);
        var ctx = new VaultAccessContext { VaultId = file.VaultId, RequestedAction = "UPLOAD", IsOtpVerifiedForTopSecret = topSecretOk };
        if (!_accessGuard.Check(user, PermissionCodes.FileUpload, $"FileId:{fileId}", ctx))
            throw new AccessDeniedException("Permission denied to delete file.", "FILE_DELETE", $"FileId:{fileId}");

        _fileRepository.UpdateFileStatus(fileId, FileStatus.Deleted.ToString());
        _auditLogger.Log(user.UserId, "FILE_DELETE", file.FileName, AuditResult.Allowed);
    }

    private VaultFile GetActiveFileOrThrow(int fileId, string notFoundMessage)
    {
        var file = _fileRepository.GetById(fileId);
        if (file == null || file.Status != FileStatus.Active)
            throw new FileNotFoundException(notFoundMessage);
        return file;
    }

    private void EnsureVaultAccess(User user, int vaultId, string permission, string action, string resource, string deniedMsg, ITopSecretSession? session)
    {
        bool topSecretOk = session != null && session.HasValidTopSecretStepUp(vaultId);
        var ctx = new VaultAccessContext { VaultId = vaultId, RequestedAction = action, IsOtpVerifiedForTopSecret = topSecretOk };
        if (!_accessGuard.Check(user, permission, resource, ctx))
            throw new AccessDeniedException(deniedMsg, permission, resource);
    }

    private (string RelativePath, byte[] ExpectedHash, string FullPath, bool IsSafe) ResolveTargetLocation(int fileId, VaultFile file, int? versionNumber)
    {
        string relativePath = file.StoredPath;
        byte[] expectedHash = file.FileHash;

        if (versionNumber.HasValue)
        {
            var matched = FileVersioningHelper.FindVersionByNumber(_fileRepository.GetVersions(fileId), versionNumber.Value)
                ?? throw new FileNotFoundException($"Version {versionNumber.Value} not found.");
            relativePath = matched.StoredPath;
            expectedHash = matched.FileHash;
        }

        string fullPath = Path.GetFullPath(Path.Combine(_storageRoot, relativePath));
        bool isSafe = fullPath.StartsWith(_storageRoot, StringComparison.OrdinalIgnoreCase);
        return (relativePath, expectedHash, fullPath, isSafe);
    }

    private VaultFile SaveNewFileInternal(User user, int vaultId, Stream contentStream, string fileName, string? contentType, bool isOtpVerified)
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

        var (storedName, relativePath, fullPath, writtenBytes, fileHash) = WriteAndVerifyBlob(vaultId, extension, safeName, contentStream);

        try
        {
            var vaultFile = new VaultFile
            {
                VaultId = vaultId,
                FileName = safeName,
                StoredFileName = storedName,
                StoredPath = relativePath,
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
            TryDeleteFile(fullPath); // Remove disk file if SQL insert fails
            throw;
        }
    }

    private (string StoredFileName, string RelativePath, string FullPath, long WrittenBytes, byte[] FileHash) WriteAndVerifyBlob(
        int vaultId, string extension, string safeName, Stream contentStream)
    {
        string vaultDir = Path.Combine(_storageRoot, $"Vault_{vaultId}");
        if (!Directory.Exists(vaultDir))
            Directory.CreateDirectory(vaultDir);

        string storedName = $"{Guid.NewGuid():N}{extension}";
        string fullPath = Path.Combine(vaultDir, storedName);
        string relativePath = Path.Combine($"Vault_{vaultId}", storedName);

        try
        {
            long writtenBytes;
            using (var dest = new FileStream(fullPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                contentStream.CopyTo(dest);
                writtenBytes = dest.Length;
            }

            if (writtenBytes <= 0 || writtenBytes > MaxFileSizeBytes)
                throw new FileValidationException($"File size ({writtenBytes} bytes) exceeds allowed range (1 B - 25 MB).", safeName);

            ValidateFileSignature(fullPath, extension);

            using var hashStream = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.Read);
            byte[] fileHash = CryptoHelper.ComputeSha256(hashStream);
            return (storedName, relativePath, fullPath, writtenBytes, fileHash);
        }
        catch
        {
            TryDeleteFile(fullPath);
            throw;
        }
    }

    private static void TryDeleteFile(string path)
    {
        if (File.Exists(path)) { try { File.Delete(path); } catch { } }
    }

    private static void ValidateFileSignature(string path, string extension)
    {
        byte[] h = new byte[8];
        using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            if (fs.Read(h, 0, h.Length) < 4 && extension != ".txt")
                throw new FileValidationException("Corrupted or empty file.", Path.GetFileName(path));
        }

        bool valid = extension switch
        {
            ".pdf" => h[0] == 0x25 && h[1] == 0x50 && h[2] == 0x44 && h[3] == 0x46,
            ".docx" or ".xlsx" => h[0] == 0x50 && h[1] == 0x4B && h[2] == 0x03 && h[3] == 0x04,
            ".jpg" or ".jpeg" => h[0] == 0xFF && h[1] == 0xD8 && h[2] == 0xFF,
            ".png" => h[0] == 0x89 && h[1] == 0x50 && h[2] == 0x4E && h[3] == 0x47,
            ".txt" => true,
            _ => false
        };

        if (!valid)
            throw new FileValidationException($"File header signature does not match declared extension '{extension}'.", Path.GetFileName(path));
    }

    private static string GetMimeType(string ext) => ext switch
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

// ==================== 5. WEB API CONTROLLER ====================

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
        if (!TryGetAuth(out var user, out var session, out var err)) return err!;

        string? stepUpOtp = Request.Headers["X-StepUp-Otp"].FirstOrDefault();
        var files = _vaultService.GetVaultFiles(user, vaultId, stepUpOtp, session);
        return Ok(files.Select(MapFileDto).ToList());
    }

    [HttpPost("vaults/{vaultId:int}/files")]
    [RequestSizeLimit(30 * 1024 * 1024)]
    public IActionResult UploadFile(int vaultId, IFormFile file)
    {
        if (!TryGetAuth(out var user, out var session, out var err)) return err!;
        if (file == null || file.Length == 0) throw new FileValidationException("Uploaded file payload is empty.");

        EnsureTopSecretStepUpIfHeaderProvided(user, session, vaultId);
        using var stream = file.OpenReadStream();
        return StatusCode(StatusCodes.Status201Created, MapFileDto(_fileService.UploadFileStream(user, vaultId, stream, file.FileName, file.ContentType, session)));
    }

    [HttpGet("files/{fileId:int}")]
    public IActionResult GetFileById(int fileId)
    {
        if (!TryGetAuth(out var user, out var session, out var err)) return err!;
        if (!TryLoadFile(fileId, user, session, activeOnly: true, out var file, out err)) return err!;

        var ctx = new VaultAccessContext { VaultId = file.VaultId, RequestedAction = "VIEW", IsOtpVerifiedForTopSecret = session.HasValidTopSecretStepUp(file.VaultId) };
        if (!_accessGuard.Check(user, PermissionCodes.FileView, $"FileId:{fileId}", ctx))
            throw new AccessDeniedException("Permission denied to view file details.", PermissionCodes.FileView, $"FileId:{fileId}");

        var vault = _vaultRepository.GetById(file.VaultId);
        var uploader = _userRepository?.GetById(file.UploadedBy);
        var versions = _fileRepository.GetVersions(fileId).Select(MapVersionDto).ToList();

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
        if (!TryGetAuth(out var user, out var session, out var err)) return err!;
        if (!TryLoadFile(fileId, user, session, activeOnly: false, out _, out err)) return err!;
        return Ok(MapFileDto(_fileService.RenameFile(user, fileId, req.FileName, session)));
    }

    [HttpPost("files/{fileId:int}/versions")]
    [RequestSizeLimit(30 * 1024 * 1024)]
    public IActionResult UploadFileVersion(int fileId, IFormFile file)
    {
        if (!TryGetAuth(out var user, out var session, out var err)) return err!;
        if (!TryLoadFile(fileId, user, session, activeOnly: false, out _, out err)) return err!;
        if (file == null || file.Length == 0) throw new FileValidationException("Uploaded version payload is empty.");

        using var stream = file.OpenReadStream();
        var ver = _fileService.UploadNewVersionStream(user, fileId, stream, file.FileName, session);
        return StatusCode(StatusCodes.Status201Created, MapVersionDto(ver));
    }

    [HttpGet("files/{fileId:int}/download")]
    public IActionResult DownloadFile(int fileId, [FromQuery] int? version = null)
    {
        if (!TryGetAuth(out var user, out var session, out var err)) return err!;
        if (!TryLoadFile(fileId, user, session, activeOnly: true, out _, out err)) return err!;

        var (stream, meta) = _fileService.DownloadFile(user, fileId, version, session);
        return File(stream, meta.ContentType ?? "application/octet-stream", meta.FileName);
    }

    [HttpGet("files/{fileId:int}/verify")]
    public IActionResult VerifyFile(int fileId, [FromQuery] int? version = null)
    {
        if (!TryGetAuth(out var user, out var session, out var err)) return err!;
        if (!TryLoadFile(fileId, user, session, activeOnly: true, out _, out err)) return err!;

        return Ok(_fileService.VerifyFileIntegrity(user, fileId, version, session));
    }

    [HttpDelete("files/{fileId:int}")]
    public IActionResult DeleteFile(int fileId)
    {
        if (!TryGetAuth(out var user, out var session, out var err)) return err!;
        if (!TryLoadFile(fileId, user, session, activeOnly: false, out _, out err)) return err!;

        _fileService.DeleteFile(user, fileId, session);
        return Ok(new { deleted = true, fileId });
    }

    private bool TryGetAuth(out User user, out ITopSecretSession session, out IActionResult? errorResult)
    {
        user = (HttpContext.Items[SecurityDefaults.CurrentUserItemKey] as User)!;
        session = (HttpContext.Items[SecurityDefaults.CurrentSessionItemKey] as ITopSecretSession)!;
        if (user == null || session == null)
        {
            errorResult = Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));
            return false;
        }
        errorResult = null;
        return true;
    }

    private bool TryLoadFile(int fileId, User user, ITopSecretSession session, bool activeOnly, out VaultFile file, out IActionResult? errorResult)
    {
        file = _fileRepository.GetById(fileId)!;
        if (file == null || (activeOnly && file.Status != FileStatus.Active))
        {
            errorResult = NotFound(new ApiErrorResponse(404, "NOT_FOUND", "File not found."));
            return false;
        }
        EnsureTopSecretStepUpIfHeaderProvided(user, session, file.VaultId);
        errorResult = null;
        return true;
    }

    private void EnsureTopSecretStepUpIfHeaderProvided(User user, ITopSecretSession session, int vaultId)
    {
        var vault = _vaultRepository.GetById(vaultId);
        if (vault?.Classification != VaultClassification.TopSecret || user.IsSystemAccount || session.HasValidTopSecretStepUp(vaultId))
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

    private static object MapVersionDto(FileVersion v) => new
    {
        v.VersionId,
        v.FileId,
        v.VersionNumber,
        v.SizeBytes,
        fileHashHex = CryptoHelper.ToHexString(v.FileHash),
        v.UploadedBy,
        v.UploadedAt
    };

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
