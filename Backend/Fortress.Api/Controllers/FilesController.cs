using Fortress.Api.DTOs;
using Fortress.Api.Middleware;
using Fortress.Core.Enums;
using Fortress.Core.Exceptions;
using Fortress.Core.Helpers;
using Fortress.Core.Interfaces;
using Fortress.Core.Models.Domain;
using Fortress.Services.AccessControl;
using Fortress.Services.Files;
using Fortress.Services.Vaults;
using Microsoft.AspNetCore.Mvc;

namespace Fortress.Api.Controllers;

[ApiController]
[Route("api")]
public class FilesController : ControllerBase
{
    private readonly VaultService _vaultService;
    private readonly FileService _fileService;
    private readonly IFileRepository _fileRepository;
    private readonly IVaultRepository _vaultRepository;
    private readonly IAccessGuard _accessGuard;
    private readonly IOtpService _otpService;
    private readonly IUserSessionRepository _sessionRepository;

    public FilesController(
        VaultService vaultService,
        FileService fileService,
        IFileRepository fileRepository,
        IVaultRepository vaultRepository,
        IAccessGuard accessGuard,
        IOtpService otpService,
        IUserSessionRepository sessionRepository)
    {
        _vaultService = vaultService;
        _fileService = fileService;
        _fileRepository = fileRepository;
        _vaultRepository = vaultRepository;
        _accessGuard = accessGuard;
        _otpService = otpService;
        _sessionRepository = sessionRepository;
    }

    [HttpGet("vaults/{vaultId:int}/files")]
    public IActionResult GetVaultFiles(int vaultId)
    {
        var user = HttpContext.GetCurrentUser();
        var session = HttpContext.GetCurrentSession();
        if (user == null || session == null)
            return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        string? stepUpOtp = Request.Headers["X-StepUp-Otp"].FirstOrDefault();
        var files = _vaultService.GetVaultFiles(user, vaultId, stepUpOtp, session);
        return Ok(files.Select(MapFileDto));
    }

    [HttpPost("vaults/{vaultId:int}/files")]
    [RequestSizeLimit(30 * 1024 * 1024)]
    public IActionResult UploadFile(int vaultId, IFormFile file)
    {
        var user = HttpContext.GetCurrentUser();
        var session = HttpContext.GetCurrentSession();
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
        var user = HttpContext.GetCurrentUser();
        var session = HttpContext.GetCurrentSession();
        if (user == null || session == null)
            return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        var file = _fileRepository.GetById(fileId);
        if (file == null || file.Status != FileStatus.Active)
            return NotFound(new ApiErrorResponse(404, "NOT_FOUND", "File not found."));

        EnsureTopSecretStepUpIfHeaderProvided(user, session, file.VaultId);
        bool topSecretOk = session.HasValidTopSecretStepUp(file.VaultId);
        var ctx = new VaultAccessContext { VaultId = file.VaultId, RequestedAction = "VIEW", IsOtpVerifiedForTopSecret = topSecretOk };
        if (!_accessGuard.Check(user, "FILE_VIEW", $"FileId:{fileId}", ctx))
            throw new AccessDeniedException("Permission denied to view file details.", "FILE_VIEW", $"FileId:{fileId}");

        var versions = _fileRepository.GetVersions(fileId).Select(v => new
        {
            v.VersionId,
            v.FileId,
            v.VersionNumber,
            v.SizeBytes,
            fileHashHex = CryptoHelper.ToHexString(v.FileHash),
            v.UploadedBy,
            v.UploadedAt
        });

        return Ok(new { file = MapFileDto(file), versions });
    }

    [HttpPut("files/{fileId:int}")]
    public IActionResult UpdateFileMetadata(int fileId, [FromBody] UpdateFileMetadataRequest req)
    {
        var user = HttpContext.GetCurrentUser();
        var session = HttpContext.GetCurrentSession();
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
        var user = HttpContext.GetCurrentUser();
        var session = HttpContext.GetCurrentSession();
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
        var user = HttpContext.GetCurrentUser();
        var session = HttpContext.GetCurrentSession();
        if (user == null || session == null)
            return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        var existing = _fileRepository.GetById(fileId);
        if (existing == null || existing.Status != FileStatus.Active)
            return NotFound(new ApiErrorResponse(404, "NOT_FOUND", "File not found."));

        EnsureTopSecretStepUpIfHeaderProvided(user, session, existing.VaultId);
        var (stream, meta) = _fileService.DownloadFile(user, fileId, version, session);
        return File(stream, meta.ContentType ?? "application/octet-stream", meta.FileName);
    }

    [HttpDelete("files/{fileId:int}")]
    public IActionResult DeleteFile(int fileId)
    {
        var user = HttpContext.GetCurrentUser();
        var session = HttpContext.GetCurrentSession();
        if (user == null || session == null)
            return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        var existing = _fileRepository.GetById(fileId);
        if (existing == null) return NotFound(new ApiErrorResponse(404, "NOT_FOUND", "File not found."));

        EnsureTopSecretStepUpIfHeaderProvided(user, session, existing.VaultId);
        _fileService.DeleteFile(user, fileId, session);
        return Ok(new { deleted = true, fileId });
    }

    private void EnsureTopSecretStepUpIfHeaderProvided(
        Fortress.Core.Models.Domain.Users.User user,
        UserSession session,
        int vaultId)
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
            _sessionRepository.GrantTopSecretAccess(session.SessionId, vaultId, expiresAt);
            session.TopSecretVaultId = vaultId;
            session.TopSecretTokenExpiresAt = expiresAt;
        }
    }

    private static object MapFileDto(VaultFile f) => new
    {
        f.FileId,
        f.VaultId,
        f.FileName,
        f.Extension,
        f.ContentType,
        f.SizeBytes,
        f.UploadedBy,
        f.UploadedAt,
        fileHashHex = CryptoHelper.ToHexString(f.FileHash),
        status = f.Status.ToString()
    };
}
