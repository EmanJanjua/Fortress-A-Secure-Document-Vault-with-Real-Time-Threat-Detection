using Fortress.Modules.Module07_FileManagement;
using Fortress.Modules.Module06_VaultManagement;
using Fortress.Shared.Contracts;
using Fortress.Shared.Database;
using Fortress.Shared.Models;
using Fortress.Modules.Module01_UserRoleManagement;
using Fortress.Api.DTOs;
using Fortress.Api.Middleware;
using Fortress.Shared.Utilities;
using Fortress.Core.Interfaces;
using Fortress.Core.Models.Domain;
using Fortress.Services.Sharing;
using Microsoft.AspNetCore.Mvc;

namespace Fortress.Api.Controllers;

[ApiController]
[Route("api/share-links")]
public class ShareLinksController : ControllerBase
{
    private readonly ShareService _shareService;
    private readonly IFileRepository _fileRepository;
    private readonly IVaultRepository _vaultRepository;
    private readonly IGuestInvitationRepository _invitationRepository;
    private readonly IUserRepository? _userRepository;

    public ShareLinksController(
        ShareService shareService,
        IFileRepository fileRepository,
        IVaultRepository vaultRepository,
        IGuestInvitationRepository invitationRepository,
        IUserRepository? userRepository = null)
    {
        _shareService = shareService;
        _fileRepository = fileRepository;
        _vaultRepository = vaultRepository;
        _invitationRepository = invitationRepository;
        _userRepository = userRepository;
    }

    [HttpGet]
    public IActionResult GetShareLinks()
    {
        var user = HttpContext.GetCurrentUser();
        if (user == null) return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        var links = _shareService.GetLinksForUser(user).Select(MapShareLinkDto);
        return Ok(links);
    }

    [HttpPost]
    public IActionResult CreateShareLink([FromBody] CreateShareLinkRequest req)
    {
        var user = HttpContext.GetCurrentUser();
        var session = HttpContext.GetCurrentSession();
        if (user == null || session == null)
            return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        string? otp = req.StepUpOtp ?? Request.Headers["X-StepUp-Otp"].FirstOrDefault();
        var (rawToken, link) = _shareService.CreateShareLink(
            user, req.FileId, otp, req.DurationMinutes, req.MaxViews, req.AllowDownload, req.RequiresOtp, session);

        return StatusCode(StatusCodes.Status201Created, new
        {
            link = MapShareLinkDto(link),
            rawToken
        });
    }

    [HttpDelete("{linkId:int}")]
    public IActionResult RevokeShareLink(int linkId)
    {
        var user = HttpContext.GetCurrentUser();
        if (user == null) return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        _shareService.RevokeLink(user, linkId);
        return Ok(new { revoked = true, linkId });
    }

    [HttpPost("access")]
    public IActionResult AccessSharedFile([FromBody] AccessSharedFileRequest req)
    {
        var (link, file) = _shareService.ResolveSharedFile(req.RawToken, req.ConsumeView);
        var pending = _invitationRepository.GetPendingByLinkId(link.LinkId);

        return Ok(new
        {
            link = MapShareLinkDto(link),
            file = new
            {
                file.FileId,
                file.VaultId,
                file.FileName,
                file.Extension,
                file.ContentType,
                file.SizeBytes,
                fileHashHex = CryptoHelper.ToHexString(file.FileHash)
            },
            pendingInvitation = pending == null ? null : new
            {
                pending.InvitationId,
                pending.GuestEmail,
                pending.Status
            }
        });
    }

    private object MapShareLinkDto(ShareLink l)
    {
        var file = _fileRepository.GetById(l.FileId);
        var vault = file != null ? _vaultRepository.GetById(file.VaultId) : null;
        var creator = _userRepository?.GetById(l.CreatedBy);
        string computedStatus = l.IsRevoked
            ? "Revoked"
            : l.ExpiresAt <= DateTime.UtcNow
                ? "Expired"
                : l.ViewsUsed >= l.MaxViews
                    ? "Exhausted"
                    : "Active";

        return new
        {
            l.LinkId,
            l.FileId,
            fileName = file?.FileName ?? "Unknown",
            vaultName = vault?.Name ?? "Unknown",
            l.CreatedBy,
            createdByName = creator?.FullName ?? $"User #{l.CreatedBy}",
            l.CreatedAt,
            l.ExpiresAt,
            l.MaxViews,
            l.ViewsUsed,
            viewsRemaining = Math.Max(0, l.MaxViews - l.ViewsUsed),
            l.AllowDownload,
            l.RequiresOtp,
            l.IsRevoked,
            computedStatus
        };
    }
}
