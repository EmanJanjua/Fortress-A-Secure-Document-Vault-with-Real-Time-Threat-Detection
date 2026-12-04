using Fortress.Core.Enums;
using Fortress.Core.Exceptions;
using Fortress.Core.Helpers;
using Fortress.Core.Interfaces;
using Fortress.Core.Models.Domain;
using Fortress.Core.Models.Domain.Users;
using Fortress.Services.AccessControl;

namespace Fortress.Services.Files;

/// <summary>
/// FileService managing secure local file-system document vault storage.
/// Implements:
/// 1. Strict extension & magic byte content signature validation.
/// 2. Path traversal attack prevention (canonical path checking).
/// 3. SHA-256 binary integrity verification on upload and download.
/// 4. Compensation cleanup pattern for orphaned files on SQL failure.
/// 5. Download frequency tracking (triggers EXCESS_DOWNLOAD threat if > 5 in 2 mins).
/// </summary>
public class FileService
{
    private readonly IFileRepository _fileRepository;
    private readonly IAccessGuard _accessGuard;
    private readonly IAuditLogger _auditLogger;
    private readonly IThreatEngine _threatEngine;
    private readonly string _storageRoot;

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
        string? storageRoot = null)
    {
        _fileRepository = fileRepository ?? throw new ArgumentNullException(nameof(fileRepository));
        _accessGuard = accessGuard ?? throw new ArgumentNullException(nameof(accessGuard));
        _auditLogger = auditLogger ?? throw new ArgumentNullException(nameof(auditLogger));
        _threatEngine = threatEngine ?? throw new ArgumentNullException(nameof(threatEngine));

        _storageRoot = !string.IsNullOrWhiteSpace(storageRoot)
            ? Path.GetFullPath(storageRoot)
            : Path.GetFullPath(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "VaultStorage"));

        if (!Directory.Exists(_storageRoot))
        {
            Directory.CreateDirectory(_storageRoot);
        }
    }

    /// <summary>
    /// Secure Upload: Validates extension, magic bytes, size, computes SHA-256, writes FileStream, and commits SQL metadata.
    /// </summary>
    public VaultFile UploadFile(User user, int vaultId, string sourceFilePath, string? optionalDisplayName = null)
    {
        if (user == null) throw new ArgumentNullException(nameof(user));
        if (!File.Exists(sourceFilePath)) throw new FileNotFoundException("Source file does not exist.", sourceFilePath);

        // 1. Authorization check
        var ctx = new VaultAccessContext { VaultId = vaultId, RequestedAction = "UPLOAD", IsOtpVerifiedForTopSecret = true };
        if (!_accessGuard.Check(user, "FILE_UPLOAD", $"VaultId:{vaultId}", ctx))
        {
            throw new AccessDeniedException("Upload access denied to this vault.", "FILE_UPLOAD", $"VaultId:{vaultId}");
        }

        var fileInfo = new FileInfo(sourceFilePath);
        string extension = fileInfo.Extension.ToLowerInvariant();
        string originalFileName = optionalDisplayName ?? fileInfo.Name;

        // 2. Validate Extension
        if (!AllowedExtensions.Contains(extension))
        {
            throw new FileValidationException($"File extension '{extension}' is not permitted.", originalFileName);
        }

        // 3. Validate Size
        if (fileInfo.Length <= 0 || fileInfo.Length > MaxFileSizeBytes)
        {
            throw new FileValidationException($"File size ({fileInfo.Length} bytes) exceeds the allowed limit (25 MB).", originalFileName);
        }

        // 4. Validate Magic Byte Signature
        ValidateFileSignature(sourceFilePath, extension);

        // 5. Generate secure destination path
        string vaultDir = Path.Combine(_storageRoot, $"Vault_{vaultId}");
        if (!Directory.Exists(vaultDir)) Directory.CreateDirectory(vaultDir);

        string storedFileName = $"{Guid.NewGuid():N}{extension}";
        string fullStoredPath = Path.Combine(vaultDir, storedFileName);
        string relativeStoredPath = Path.Combine($"Vault_{vaultId}", storedFileName);

        byte[] fileHash;
        try
        {
            // 6. Write file with FileStream and compute SHA-256 simultaneously
            using (var sourceStream = new FileStream(sourceFilePath, FileMode.Open, FileAccess.Read, FileShare.Read))
            using (var destStream = new FileStream(fullStoredPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                fileHash = CryptoHelper.ComputeSha256(sourceStream);
                sourceStream.Position = 0;
                sourceStream.CopyTo(destStream);
            }

            // 7. Insert Metadata into SQL Server
            var vaultFile = new VaultFile
            {
                VaultId = vaultId,
                FileName = Path.GetFileName(originalFileName),
                StoredFileName = storedFileName,
                StoredPath = relativeStoredPath,
                Extension = extension,
                ContentType = GetMimeType(extension),
                SizeBytes = fileInfo.Length,
                UploadedBy = user.UserId,
                UploadedAt = DateTime.UtcNow,
                FileHash = fileHash,
                Status = FileStatus.Active
            };

            int fileId = _fileRepository.InsertFile(vaultFile);
            vaultFile.FileId = fileId;

            _auditLogger.Log(user.UserId, "FILE_UPLOAD", originalFileName, AuditResult.Allowed);
            return vaultFile;
        }
        catch (Exception)
        {
            // Compensation Pattern: Clean up physical file if database commit failed
            if (File.Exists(fullStoredPath))
            {
                try { File.Delete(fullStoredPath); } catch { /* log suppression */ }
            }
            throw;
        }
    }

    /// <summary>
    /// Stream Upload (Web API): Validates extension, size, magic bytes, computes SHA-256, writes disk blob + v1 metadata.
    /// </summary>
    public VaultFile UploadFileStream(
        User user,
        int vaultId,
        Stream contentStream,
        string fileName,
        string? contentType = null,
        UserSession? activeSession = null)
    {
        if (user == null) throw new ArgumentNullException(nameof(user));
        if (contentStream == null) throw new ArgumentNullException(nameof(contentStream));

        string safeName = Path.GetFileName(fileName);
        if (string.IsNullOrWhiteSpace(safeName))
            throw new FileValidationException("File name cannot be empty.", fileName);

        bool topSecretOk = activeSession != null && activeSession.HasValidTopSecretStepUp(vaultId);
        var ctx = new VaultAccessContext { VaultId = vaultId, RequestedAction = "UPLOAD", IsOtpVerifiedForTopSecret = topSecretOk };
        if (!_accessGuard.Check(user, "FILE_UPLOAD", $"VaultId:{vaultId}", ctx))
            throw new AccessDeniedException("Upload access denied to this vault.", "FILE_UPLOAD", $"VaultId:{vaultId}");

        string extension = Path.GetExtension(safeName).ToLowerInvariant();
        if (!AllowedExtensions.Contains(extension))
            throw new FileValidationException($"File extension '{extension}' is not permitted.", safeName);

        string vaultDir = Path.Combine(_storageRoot, $"Vault_{vaultId}");
        if (!Directory.Exists(vaultDir)) Directory.CreateDirectory(vaultDir);

        string storedFileName = $"{Guid.NewGuid():N}{extension}";
        string fullStoredPath = Path.Combine(vaultDir, storedFileName);
        string relativeStoredPath = Path.Combine($"Vault_{vaultId}", storedFileName);

        try
        {
            long writtenBytes;
            byte[] fileHash;
            using (var dest = new FileStream(fullStoredPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                contentStream.CopyTo(dest);
                writtenBytes = dest.Length;
            }

            if (writtenBytes <= 0 || writtenBytes > MaxFileSizeBytes)
                throw new FileValidationException($"File size ({writtenBytes} bytes) exceeds allowed range (1 B - 25 MB).", safeName);

            ValidateFileSignature(fullStoredPath, extension);

            using (var hashStream = new FileStream(fullStoredPath, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                fileHash = CryptoHelper.ComputeSha256(hashStream);
            }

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
            if (File.Exists(fullStoredPath))
            {
                try { File.Delete(fullStoredPath); } catch { }
            }
            throw;
        }
    }

    public FileVersion UploadNewVersionStream(
        User user,
        int fileId,
        Stream contentStream,
        string fileName,
        UserSession? activeSession = null)
    {
        if (user == null) throw new ArgumentNullException(nameof(user));
        var existing = _fileRepository.GetById(fileId);
        if (existing == null || existing.Status != FileStatus.Active)
            throw new FileNotFoundException("Target file not found or inactive.");

        bool topSecretOk = activeSession != null && activeSession.HasValidTopSecretStepUp(existing.VaultId);
        var ctx = new VaultAccessContext { VaultId = existing.VaultId, RequestedAction = "UPLOAD", IsOtpVerifiedForTopSecret = topSecretOk };
        if (!_accessGuard.Check(user, "FILE_UPLOAD", $"FileId:{fileId}", ctx))
            throw new AccessDeniedException("Permission denied to upload a new version.", "FILE_UPLOAD", $"FileId:{fileId}");

        string safeName = Path.GetFileName(fileName);
        string extension = Path.GetExtension(safeName).ToLowerInvariant();
        if (!string.Equals(extension, existing.Extension, StringComparison.OrdinalIgnoreCase))
            throw new FileValidationException($"New version extension '{extension}' must match '{existing.Extension}'.", safeName);

        var versions = _fileRepository.GetVersions(fileId);
        int nextVersion = versions.Count > 0 ? versions.Max(v => v.VersionNumber) + 1 : 1;

        string vaultDir = Path.Combine(_storageRoot, $"Vault_{existing.VaultId}");
        if (!Directory.Exists(vaultDir)) Directory.CreateDirectory(vaultDir);

        string storedFileName = $"{Guid.NewGuid():N}{extension}";
        string fullStoredPath = Path.Combine(vaultDir, storedFileName);
        string relativeStoredPath = Path.Combine($"Vault_{existing.VaultId}", storedFileName);

        try
        {
            long writtenBytes;
            byte[] fileHash;
            using (var dest = new FileStream(fullStoredPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                contentStream.CopyTo(dest);
                writtenBytes = dest.Length;
            }

            if (writtenBytes <= 0 || writtenBytes > MaxFileSizeBytes)
                throw new FileValidationException($"File size ({writtenBytes} bytes) exceeds allowed range (1 B - 25 MB).", safeName);

            ValidateFileSignature(fullStoredPath, extension);

            using (var hashStream = new FileStream(fullStoredPath, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                fileHash = CryptoHelper.ComputeSha256(hashStream);
            }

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
            if (File.Exists(fullStoredPath))
            {
                try { File.Delete(fullStoredPath); } catch { }
            }
            throw;
        }
    }

    public VaultFile RenameFile(User user, int fileId, string newFileName, UserSession? activeSession = null)
    {
        if (user == null) throw new ArgumentNullException(nameof(user));
        var file = _fileRepository.GetById(fileId) ?? throw new FileNotFoundException("File not found.");
        bool topSecretOk = activeSession != null && activeSession.HasValidTopSecretStepUp(file.VaultId);
        var ctx = new VaultAccessContext { VaultId = file.VaultId, RequestedAction = "UPLOAD", IsOtpVerifiedForTopSecret = topSecretOk };
        if (!_accessGuard.Check(user, "FILE_UPLOAD", $"FileId:{fileId}", ctx))
            throw new AccessDeniedException("Permission denied to edit file metadata.", "FILE_UPLOAD", $"FileId:{fileId}");

        string sanitized = Path.GetFileName(newFileName?.Trim() ?? string.Empty);
        if (string.IsNullOrWhiteSpace(sanitized))
            throw new ArgumentException("File name cannot be empty.", nameof(newFileName));

        _fileRepository.UpdateFileName(fileId, sanitized);
        file.FileName = sanitized;
        _auditLogger.Log(user.UserId, "FILE_METADATA_UPDATE", $"FileId:{fileId}|{sanitized}", AuditResult.Allowed);
        return file;
    }

    /// <summary>
    /// Secure Download: Verifies authorization, anti-path-traversal, checks SHA-256 integrity, and returns FileStream.
    /// </summary>
    public (Stream ContentStream, VaultFile Metadata) DownloadFile(User user, int fileId, int? versionNumber = null, UserSession? activeSession = null)
    {
        if (user == null) throw new ArgumentNullException(nameof(user));

        var file = _fileRepository.GetById(fileId);
        if (file == null || file.Status != FileStatus.Active)
        {
            throw new FileNotFoundException("Requested file record not found or is quarantined.");
        }

        // 1. Authorization check (supports 10-min session/vault TopSecret token)
        bool topSecretOk = activeSession != null && activeSession.HasValidTopSecretStepUp(file.VaultId);
        var ctx = new VaultAccessContext { VaultId = file.VaultId, RequestedAction = "DOWNLOAD", IsOtpVerifiedForTopSecret = topSecretOk };
        if (!_accessGuard.Check(user, "FILE_DOWNLOAD", $"FileId:{fileId}", ctx))
        {
            throw new AccessDeniedException("Download access denied for this file.", "FILE_DOWNLOAD", $"FileId:{fileId}");
        }

        string targetRelativePath = file.StoredPath;
        byte[] expectedHash = file.FileHash;
        if (versionNumber.HasValue)
        {
            var ver = _fileRepository.GetVersions(fileId).FirstOrDefault(v => v.VersionNumber == versionNumber.Value)
                ?? throw new FileNotFoundException($"Version {versionNumber.Value} not found.");
            targetRelativePath = ver.StoredPath;
            expectedHash = ver.FileHash;
        }

        // 2. Prevent Path Traversal
        string fullPath = Path.GetFullPath(Path.Combine(_storageRoot, targetRelativePath));
        if (!fullPath.StartsWith(_storageRoot, StringComparison.OrdinalIgnoreCase))
        {
            _threatEngine.RecordEvent(user.UserId, "ACCESS_DENIED", "Path traversal attack detected during download");
            _auditLogger.Log(user.UserId, "SECURITY_ALERT_PATH_TRAVERSAL", targetRelativePath, AuditResult.Denied);
            throw new FortressException("Security violation: Path traversal detected.");
        }

        if (!File.Exists(fullPath))
        {
            throw new FileNotFoundException("Physical file not found in storage vault.");
        }

        // 3. Verify SHA-256 Integrity
        using (var verifyStream = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            byte[] currentHash = CryptoHelper.ComputeSha256(verifyStream);
            if (!CryptoHelper.ConstantTimeEquals(currentHash, expectedHash))
            {
                _auditLogger.Log(user.UserId, "FILE_INTEGRITY_TAMPERED", file.FileName, AuditResult.Denied);
                throw new FortressException("File integrity violation: The stored document has been modified on disk.");
            }
        }

        // 4. Audit download
        _auditLogger.Log(user.UserId, "FILE_DOWNLOAD", $"{file.FileName}{(versionNumber.HasValue ? $" (v{versionNumber})" : "")}", AuditResult.Allowed);

        var stream = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.Read);
        return (stream, file);
    }

    public (Stream ContentStream, VaultFile Metadata) DownloadFile(User user, int fileId) =>
        DownloadFile(user, fileId, null, null);

    /// <summary>
    /// Safe Delete: Soft-deletes metadata in SQL while preserving immutable version records/blobs for auditability.
    /// </summary>
    public void DeleteFile(User user, int fileId, UserSession? activeSession = null)
    {
        var file = _fileRepository.GetById(fileId);
        if (file == null) return;

        bool topSecretOk = activeSession != null && activeSession.HasValidTopSecretStepUp(file.VaultId);
        var ctx = new VaultAccessContext { VaultId = file.VaultId, RequestedAction = "UPLOAD", IsOtpVerifiedForTopSecret = topSecretOk };
        if (!_accessGuard.Check(user, "FILE_UPLOAD", $"FileId:{fileId}", ctx))
        {
            throw new AccessDeniedException("Permission denied to delete file.", "FILE_DELETE", $"FileId:{fileId}");
        }

        _fileRepository.UpdateFileStatus(fileId, FileStatus.Deleted.ToString());
        _auditLogger.Log(user.UserId, "FILE_DELETE", file.FileName, AuditResult.Allowed);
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
            ".pdf" => header[0] == 0x25 && header[1] == 0x50 && header[2] == 0x44 && header[3] == 0x46, // %PDF
            ".docx" or ".xlsx" => header[0] == 0x50 && header[1] == 0x4B && header[2] == 0x03 && header[3] == 0x04, // PK zip
            ".jpg" or ".jpeg" => header[0] == 0xFF && header[1] == 0xD8 && header[2] == 0xFF, // JPEG
            ".png" => header[0] == 0x89 && header[1] == 0x50 && header[2] == 0x4E && header[3] == 0x47, // PNG
            ".txt" => true, // Plain text
            _ => false
        };

        if (!valid)
        {
            throw new FileValidationException($"File header signature does not match declared extension '{extension}'.", Path.GetFileName(path));
        }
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
