using Fortress.Modules.Module07_FileManagement;
using Fortress.Shared.Contracts;
using Fortress.Shared.Database;
using Fortress.Shared.Models;
using Fortress.Modules.Module01_UserRoleManagement;
using Fortress.Api.DTOs;
using Fortress.Api.Middleware;
using Fortress.Core.Interfaces;
using Fortress.Services.Sharing;
using Microsoft.AspNetCore.Mvc;

namespace Fortress.Api.Controllers;

[ApiController]
[Route("api/guest-invitations")]
public class GuestInvitationsController : ControllerBase
{
    private readonly GuestService _guestService;
    private readonly IShareRepository _shareRepository;
    private readonly IFileRepository _fileRepository;

    public GuestInvitationsController(
        GuestService guestService,
        IShareRepository shareRepository,
        IFileRepository fileRepository)
    {
        _guestService = guestService;
        _shareRepository = shareRepository;
        _fileRepository = fileRepository;
    }

    [HttpGet]
    public IActionResult GetGuestInvitations()
    {
        var actor = HttpContext.GetCurrentUser();
        if (actor == null) return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        var list = _guestService.GetInvitationsForActor(actor).Select(inv =>
        {
            var link = _shareRepository.GetById(inv.LinkId);
            var file = link != null ? _fileRepository.GetById(link.FileId) : null;
            return new
            {
                inv.InvitationId,
                inv.LinkId,
                inv.GuestEmail,
                inv.GuestUserId,
                inv.InvitedAt,
                inv.AcceptedAt,
                inv.Status,
                fileName = file?.FileName ?? "Unknown",
                expiresAt = link?.ExpiresAt,
                maxViews = link?.MaxViews ?? 0,
                viewsUsed = link?.ViewsUsed ?? 0
            };
        });

        return Ok(list);
    }

    [HttpPost]
    public async Task<IActionResult> InviteGuest([FromBody] InviteGuestRequest req)
    {
        var actor = HttpContext.GetCurrentUser();
        var session = HttpContext.GetCurrentSession();
        if (actor == null || session == null)
            return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        string? otp = req.StepUpOtp ?? Request.Headers["X-StepUp-Otp"].FirstOrDefault();
        var (inv, link, rawToken) = await _guestService.InviteGuestAsync(
            actor, req.FileId, req.GuestEmail, req.DurationMinutes, req.MaxViews, otp, session);

        return StatusCode(StatusCodes.Status201Created, new
        {
            invitation = inv,
            linkId = link.LinkId,
            expiresAt = link.ExpiresAt,
            rawToken
        });
    }

    [HttpPost("accept")]
    public IActionResult AcceptInvitation([FromBody] AcceptGuestInvitationRequest req)
    {
        var (guestUser, sessionToken, session) = _guestService.AcceptInvitation(
            req.RawToken, req.FullName, req.Password, req.DeviceName);

        return Ok(new
        {
            sessionToken,
            sessionId = session.SessionId,
            expiresAt = session.ExpiresAt,
            guestUser = new
            {
                guestUser.UserId,
                guestUser.FullName,
                guestUser.Email,
                guestUser.RoleId,
                status = guestUser.Status.ToString(),
                guestUser.ExpiryDate
            }
        });
    }

    [HttpDelete("{invitationId:int}")]
    public IActionResult RevokeInvitation(int invitationId)
    {
        var actor = HttpContext.GetCurrentUser();
        if (actor == null) return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        _guestService.RevokeInvitation(actor, invitationId);
        return Ok(new { revoked = true, invitationId });
    }
}
